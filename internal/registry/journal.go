package registry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/journal"
	"github.com/quietly-messenger/quietly-server/internal/quota"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Journal is where accepted changes go before they are answered (§14.2).
type Journal interface {
	// Flush returns once every committed change is on disk.
	Flush(ctx context.Context) error
	// Settle does the same if a change of this account could not be written.
	Settle(ctx context.Context, userID string) error
}

// maxChanges is how many changes of a kind an account or a device may make in a
// day. The journal keeps all of them, so without a limit one account could fill
// the disk.
const maxChanges = 100

// UseJournal sets the journal. Without one, changes are only in the database.
// It is called before the first request.
func (s *Service) UseJournal(j Journal) { s.journal = j }

// entry prepares the journal entry of a change. payer is who is charged for it,
// or "". fill completes the entry inside the transaction and may be nil.
func (s *Service) entry(e *journal.Entry, payer string, fill func()) db.Entry {
	e.At = s.now().UnixMilli()
	return func() ([]byte, error) {
		if payer != "" && !s.changes.Take(s.now(), 1, quota.Charge{Key: payer, Limit: maxChanges}) {
			return nil, wire.RateLimited(24*time.Hour/maxChanges, "too many changes of this account today")
		}
		if s.journal == nil {
			return nil, nil
		}
		if fill != nil {
			fill()
		}
		return e.Encode()
	}
}

// byDevice charges a device. An infected one must not use up what the others
// need to remove it.
func byDevice(k db.DeviceKey, kind string) string {
	return fmt.Sprintf("%s %s/%d", kind, k.UserID, k.DeviceID)
}

// Settle returns an error while a change of the account could not be written to
// the journal. Whoever gets to see such a change might take it for accepted.
func (s *Service) Settle(ctx context.Context, userID string) error {
	if s.journal == nil {
		return nil
	}
	return s.journal.Settle(ctx, userID)
}

// settled waits until the change that was just made is in the journal. It is
// also called for a repeat, because the first try may have failed right there.
func (s *Service) settled(ctx context.Context) error {
	if s.journal == nil {
		return nil
	}
	return s.journal.Flush(ctx)
}

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", journal.ErrRefused, fmt.Sprintf(format, args...))
}

// Replay applies an entry of the journal to a database that may be older. It
// checks the signatures again, so that whoever can write to the file cannot take
// over an account. Tokens have no signature. What the database knows already is
// skipped.
func (s *Service) Replay(ctx context.Context, e *journal.Entry) (applied bool, err error) {
	if !validUserID(e.UserID) {
		return false, refused("malformed user id")
	}
	if e.Until < 0 || e.Until > maxTime {
		return false, refused("the time is out of range")
	}
	for tok, needed := range map[*wire.Bytes]bool{
		&e.IntroToken:  e.Type == journal.Register || e.Type == journal.Reset || e.Type == journal.Intro,
		&e.ContactHash: e.Type == journal.Register || e.Type == journal.Reset || e.Type == journal.Contact,
	} {
		if needed && len(*tok) != tokenSize {
			return false, refused("malformed token")
		}
	}
	if e.Type == journal.Register {
		return s.replayRegistration(ctx, e)
	}
	cur, err := s.load(ctx, e.UserID)
	if wire.CodeOf(err) == wire.CodeUserNotFound {
		gone, err := s.store.Deleted(ctx, e.UserID)
		if err != nil || gone {
			return false, err
		}
		return false, refused("the account is missing")
	}
	if err != nil {
		return false, err
	}
	switch e.Type {
	case journal.List:
		return s.replayList(ctx, cur, e)
	case journal.Reset:
		return s.replayReset(ctx, cur, e)
	case journal.Delete:
		return s.replayDeletion(ctx, cur, e)
	case journal.Intro:
		return tokenReplayed(s.store.PutIntroToken(ctx, db.DeviceKey{UserID: e.UserID}, e.IntroToken, e.IntroVer, nil),
			e.IntroVer, cur.IntroTokenVer)
	case journal.Contact:
		// A repeat that only ended the overlap has the stored version.
		return tokenReplayed(s.store.PutContactToken(ctx, db.DeviceKey{UserID: e.UserID}, e.ContactHash, e.ContactVer, e.StopPrevious,
			time.UnixMilli(e.Until), nil), e.ContactVer, cur.ContactTokenVer)
	}
	return false, refused("unknown type")
}

func tokenReplayed(err error, ver, stored uint32) (applied bool, _ error) {
	if errors.Is(err, db.ErrConflict) {
		if ver <= stored {
			return false, nil
		}
		return false, refused("token version %d does not follow %d", ver, stored)
	}
	return err == nil && ver > stored, err
}

// maxTime is the end of the year 9999 in Unix milliseconds.
const maxTime = 253402300799999

func (s *Service) replayRegistration(ctx context.Context, e *journal.Entry) (bool, error) {
	// Most entries are known. An account that is gone may have lost its name to
	// another one since.
	if gone, err := s.store.Deleted(ctx, e.UserID); err != nil || gone {
		return false, err
	}
	if _, err := s.store.Account(ctx, e.UserID); !errors.Is(err, db.ErrNotFound) {
		return false, err
	}
	l, err := account.VerifyList(e.AIK, e.List, e.ListSig)
	if err != nil {
		return false, refused("%v", err)
	}
	id, err := account.DeriveUserID(e.AIK)
	if err != nil || l.UserID != id || id.String() != e.UserID || len(l.Entries) != 1 || len(e.Records) != 1 {
		return false, refused("the parts do not belong together")
	}
	dev, err := l.Device(e.AIK, e.Records[0])
	if err != nil {
		return false, refused("%v", err)
	}
	err = s.store.CreateAccount(ctx, &db.Account{
		UserID: e.UserID, Username: l.Username, AIK: e.AIK,
		List:       listRow(wire.SignedList{List: e.List, Sig: e.ListSig}, l),
		IntroToken: e.IntroToken, IntroTokenVer: e.IntroVer, ContactHash: e.ContactHash, ContactTokenVer: e.ContactVer,
	}, &db.NewDevice{Device: db.Device{ID: dev.DeviceID, Record: e.Records[0]}}, nil, nil)
	if errors.Is(err, db.ErrUsernameTaken) {
		return false, refused("the username belongs to another account")
	}
	return err == nil, err
}

func (s *Service) replayList(ctx context.Context, cur *stored, e *journal.Entry) (bool, error) {
	if old, err := s.older(cur, e); old || err != nil {
		return false, err
	}
	var records []wire.Bytes // of those devices that are new here
	for _, raw := range e.Records {
		rec, err := account.ParseRecord(raw)
		if err != nil {
			return false, refused("%v", err)
		}
		if !cur.list.Has(rec.DeviceID) {
			records = append(records, raw)
		}
	}
	next, added, err := account.VerifyNextList(cur.AIK, cur.list, e.List, e.ListSig, rawRecords(records))
	if err != nil {
		return false, refused("%v", err)
	}
	return s.replayChange(ctx, cur, next, &db.ListChange{
		List: listRow(wire.SignedList{List: e.List, Sig: e.ListSig}, next), Add: newDevices(added, records),
	})
}

// older reports whether the database has the list of an entry or a later one.
func (s *Service) older(cur *stored, e *journal.Entry) (bool, error) {
	l, err := account.ParseList(e.List)
	if err != nil {
		return false, refused("%v", err)
	}
	return l.Version <= cur.List.Version, nil
}

func (s *Service) replayReset(ctx context.Context, cur *stored, e *journal.Entry) (bool, error) {
	if old, err := s.older(cur, e); old || err != nil {
		return false, err
	}
	reset := &account.SignedReset{Statement: e.Statement, Signature: e.StatementSig}
	st, err := reset.Verify()
	if err != nil {
		return false, refused("%v", err)
	}
	if !bytes.Equal(st.OldKey, cur.AIK) || len(e.Records) != 1 {
		return false, refused("the account has another key")
	}
	next, dev, err := s.verifyReset(ctx, cur, st, reset, wire.SignedList{List: e.List, Sig: e.ListSig}, e.Records[0])
	if wire.CodeOf(err) != "" {
		return false, refused("%v", err)
	}
	if err != nil {
		return false, err
	}
	return s.replayChange(ctx, cur, next, &db.ListChange{
		List: listRow(wire.SignedList{List: e.List, Sig: e.ListSig}, next), Add: newDevices([]*account.Device{dev}, e.Records),
		NewIdentity: &db.NewIdentity{
			AIK: st.NewKey, Reset: db.Reset{Statement: e.Statement, Sig: e.StatementSig},
			IntroToken: e.IntroToken, IntroTokenVer: e.IntroVer, ContactHash: e.ContactHash, ContactTokenVer: e.ContactVer,
		},
	})
}

func (s *Service) replayChange(ctx context.Context, cur *stored, next *account.List, c *db.ListChange) (bool, error) {
	c.UserID, c.ExpectAIK, c.ExpectVersion = cur.UserID, cur.AIK, cur.List.Version
	c.Remove = cur.list.Removed(next)
	err := s.store.ApplyList(ctx, c)
	return err == nil, err
}

func (s *Service) replayDeletion(ctx context.Context, cur *stored, e *journal.Entry) (bool, error) {
	id, err := account.ParseUserID(e.UserID)
	if err != nil {
		return false, err
	}
	if err := account.VerifyDelete(cur.AIK, id, e.StatementTS, e.StatementSig); err != nil {
		return false, refused("%v", err)
	}
	_, err = s.store.DeleteAccount(ctx, e.UserID, 0, cur.AIK, int64(e.StatementTS), e.StatementSig, time.UnixMilli(e.Until), nil)
	return err == nil, err
}

// allRecords are the records of every device in next: those that cur has and the
// added ones. With all of them, an entry can be applied even if the one that
// added a device is missing.
func allRecords(cur *stored, next *account.List, added []wire.Bytes) []wire.Bytes {
	out := slices.Clone(added)
	for _, d := range cur.Devices {
		if next.Has(d.ID) {
			out = append(out, d.Record)
		}
	}
	return out
}

// newDevices are the rows for added devices, whose records come in the same
// order. They have no manifest until the devices upload one.
func newDevices(added []*account.Device, records []wire.Bytes) []db.NewDevice {
	out := make([]db.NewDevice, len(added))
	for i, d := range added {
		out[i] = db.NewDevice{Device: db.Device{ID: d.DeviceID, Record: records[i]}}
	}
	return out
}
