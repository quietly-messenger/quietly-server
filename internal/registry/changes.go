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

	// Under one account key. A reset brings new allowances: whoever had the old
	// key cannot use up the next one's.
	keyLists    = 300 // lists and restores
	keyRestores = 100
	keyTokens   = 1000 // of one kind

	accountResets = 10
)

// change is a change of an account on its way through the database.
type change struct {
	entry *journal.Entry
	// charges are what it costs under the account key aik.
	charges func(aik []byte) []quota.Charge
	paid    []quota.Charge
	at      time.Time // when they were paid
	// release ends the use of the device, or is nil.
	release func()
}

// charges makes a device pay and its account. An infected device must not use up
// what the others need to remove it.
func charges(kind, userID string, device uint16, each, all int64) func([]byte) []quota.Charge {
	return func(aik []byte) []quota.Charge {
		key := fmt.Sprintf("%s %s %x", kind, userID, keyHash(aik))
		return []quota.Charge{{Key: fmt.Sprintf("%s %d", key, device), Limit: each}, {Key: key, Limit: all}}
	}
}

// restoreCharges do not count by device, since a fresh installation is always
// another one. A restore is a list too.
func restoreCharges(userID string) func([]byte) []quota.Charge {
	return func(aik []byte) []quota.Charge {
		key := fmt.Sprintf("%s %x", userID, keyHash(aik))
		return []quota.Charge{{Key: "restore " + key, Limit: keyRestores}, {Key: "list " + key, Limit: keyLists}}
	}
}

func resetCharges(userID string) func([]byte) []quota.Charge {
	return func([]byte) []quota.Charge { return []quota.Charge{{Key: "reset " + userID, Limit: accountResets}} }
}

// note is the db.Entry of a change. It is called inside the transaction, when
// the change is sure to fit, so a repeat or a conflict costs nothing.
func (s *Service) note(c *change, fill func()) db.Entry {
	return func(aik []byte) ([]byte, error) {
		now := s.now()
		if c.charges != nil {
			cost := c.charges(aik)
			if !s.changes.Take(now, 1, cost...) {
				// The allowance comes back bit by bit over the next day.
				return nil, wire.RateLimited(time.Hour, "too many changes of this account today")
			}
			c.paid, c.at = cost, now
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
// Nobody else should have to wait for that.
func (s *Service) done(ctx context.Context, c *change, err error) error {
	if err == nil {
		if c.release != nil {
			c.release()
		}
		return s.settled(ctx)
	}
	if len(c.paid) > 0 {
		s.changes.Return(s.now(), c.at, 1, c.paid...)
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
