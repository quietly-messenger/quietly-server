package registry

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/journal"
	"github.com/quietly-messenger/quietly-server/internal/quota"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Journal is where accepted changes go before they are answered (§14.2).
type Journal interface {
	// Flush returns once every committed change is on disk.
	Flush(ctx context.Context) error
	// Settle does the same if a change of this account waits.
	Settle(ctx context.Context, userID string) error
}

// UseJournal sets the journal. Without one, changes are only in the database.
// It is called before the first request.
func (s *Service) UseJournal(j Journal) { s.journal = j }

// How many changes are accepted in a day. The journal keeps all of them, so
// without limits one account could fill the disk.
const (
	deviceChanges = 100 // of one kind, by one device
	keyLists      = 300 // lists and restores under one account key
	keyRestores   = 100
	accountTokens = 1000 // of one kind, by all devices
)

// change is a change of an account on its way through the database.
type change struct {
	entry   *journal.Entry
	charges []quota.Charge
	taken   time.Time // when the charges were taken, or zero
}

// listCharges are for a list or a restore under a key. A reset is not charged,
// since an account has only a few in its life, and it brings a new allowance:
// whoever had the old key cannot use up the next one's.
func listCharges(userID string, aik []byte, by quota.Charge) []quota.Charge {
	return []quota.Charge{by, {Key: fmt.Sprintf("lists %s %x", userID, sha256.Sum256(aik)), Limit: keyLists}}
}

// byDevice charges a device. An infected one must not use up what the others
// need to remove it.
func byDevice(k db.DeviceKey, kind string) quota.Charge {
	return quota.Charge{Key: fmt.Sprintf("%s %s/%d", kind, k.UserID, k.DeviceID), Limit: deviceChanges}
}

func tokenCharges(k db.DeviceKey, kind string) []quota.Charge {
	return []quota.Charge{byDevice(k, kind), {Key: kind + " " + k.UserID, Limit: accountTokens}}
}

// note is the db.Entry of a change. It is called inside the transaction, when
// the change is sure to fit, so a repeat or a conflict costs nothing.
func (s *Service) note(c *change, fill func()) db.Entry {
	return func(aik []byte) ([]byte, error) {
		now := s.now()
		if len(c.charges) > 0 {
			if !s.changes.Take(now, 1, c.charges...) {
				// The allowance comes back bit by bit over the next day.
				return nil, wire.RateLimited(time.Hour, "too many changes of this account today")
			}
			c.taken = now
		}
		if s.journal == nil {
			return nil, nil
		}
		if fill != nil {
			fill()
		}
		c.entry.At = now.UnixMilli()
		switch c.entry.Type {
		case journal.List, journal.Intro, journal.Contact:
			c.entry.Key = keyHash(aik)
		}
		return c.entry.Encode()
	}
}

// done ends a change. On success it returns once the change is in the journal.
func (s *Service) done(ctx context.Context, c *change, err error) error {
	if err == nil {
		return s.settled(ctx)
	}
	if !c.taken.IsZero() {
		s.changes.Return(s.now(), c.taken, 1, c.charges...)
	}
	return err
}

// settled waits until the change that was just made is in the journal. It is
// also called for a repeat, because the first try may have failed right there.
func (s *Service) settled(ctx context.Context) error {
	if s.journal == nil {
		return nil
	}
	return s.journal.Flush(ctx)
}

// Settle returns an error while a change of the account is not in the journal.
// It stands before every answer from which a client learns that an earlier
// request of its own, whose answer got lost, went through.
func (s *Service) Settle(ctx context.Context, userID string) error {
	if s.journal == nil {
		return nil
	}
	return s.journal.Settle(ctx, userID)
}

func keyHash(aik []byte) []byte {
	h := sha256.Sum256(aik)
	return h[:]
}

// restoreCharge is by account key and not by device, since a fresh installation
// is always another device.
func restoreCharge(cur *stored) quota.Charge {
	return quota.Charge{Key: fmt.Sprintf("restore %s %x", cur.UserID, keyHash(cur.AIK)), Limit: keyRestores}
}
