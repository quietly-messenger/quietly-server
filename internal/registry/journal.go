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
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// maxTime is the end of the year 9999 in Unix milliseconds.
const maxTime = 253402300799999

func refused(format string, args ...any) error {
	return fmt.Errorf("%w: %s", journal.ErrRefused, fmt.Sprintf(format, args...))
}

// Replay applies an entry of the journal to a database that may be older. It
// checks the signatures again, so that whoever can write to the file cannot take
// over an account. Tokens have no signature. What the database knows already is
// skipped.
func (s *Service) Replay(ctx context.Context, e *journal.Entry) (applied bool, err error) {
	applied, err = s.replay(ctx, e)
	if db.IsBadValue(err) {
		// One entry must not keep the server from starting.
		return false, refused("%v", err)
	}
	return applied, err
}

func (s *Service) replay(ctx context.Context, e *journal.Entry) (applied bool, err error) {
	if !validUserID(e.UserID) {
		return false, refused("malformed user id")
	}
	if e.Until < 0 || e.Until > maxTime {
		return false, refused("the time is out of range")
	}
	if needsIntro := e.Type == journal.Register || e.Type == journal.Reset || e.Type == journal.Intro; needsIntro &&
		(len(e.IntroToken) != tokenSize || e.IntroVer == 0) {
		return false, refused("malformed intro token")
	}
	if needsContact := e.Type == journal.Register || e.Type == journal.Reset || e.Type == journal.Contact; needsContact &&
		(len(e.ContactHash) != tokenSize || e.ContactVer == 0) {
		return false, refused("malformed contact token")
	}
	if gone, err := s.store.Deleted(ctx, e.UserID); err != nil || gone {
		return false, err
	}
	cur, err := s.load(ctx, e.UserID)
	switch {
	case wire.CodeOf(err) == wire.CodeUserNotFound:
		if e.Type == journal.Register {
			return s.replayRegistration(ctx, e)
		}
		return false, refused("the account is missing")
	case err != nil:
		return false, err
	}
	switch e.Type {
	case journal.Register:
		return false, nil
	case journal.Reset:
		return s.replayReset(ctx, cur, e)
	case journal.Delete:
		return s.replayDeletion(ctx, cur, e)
	case journal.List, journal.Intro, journal.Contact:
	default:
		return false, refused("unknown type")
	}
	// Numbers are compared only under one account key.
	if !bytes.Equal(e.Key, keyHash(cur.AIK)) {
		earlier, err := s.earlierKeys(ctx, cur)
		if err != nil {
			return false, err
		}
		if slices.ContainsFunc(earlier, func(k []byte) bool { return bytes.Equal(e.Key, keyHash(k)) }) {
			return false, nil
		}
		return false, refused("the account has another key")
	}
	switch e.Type {
	case journal.List:
		return s.replayList(ctx, cur, e)
	case journal.Intro:
		return tokenReplayed(s.store.PutIntroToken(ctx, db.DeviceKey{UserID: e.UserID}, e.IntroToken, e.IntroVer, nil),
			e.IntroVer, cur.IntroTokenVer)
	default:
		// A repeat that only ended the overlap has the stored version.
		return tokenReplayed(s.store.PutContactToken(ctx, db.DeviceKey{UserID: e.UserID}, e.ContactHash, e.ContactVer, e.StopPrevious,
			time.UnixMilli(e.Until), nil), e.ContactVer, cur.ContactTokenVer)
	}
}

// earlierKeys are the account keys that were replaced.
func (s *Service) earlierKeys(ctx context.Context, cur *stored) ([][]byte, error) {
	history, err := s.store.ResetHistory(ctx, cur.UserID)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, len(history))
	for i, r := range history {
		st, err := account.ParseReset(r.Statement)
		if err != nil {
			return nil, fmt.Errorf("stored reset statement: %w", err)
		}
		out[i] = st.OldKey
	}
	return out, nil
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

func (s *Service) replayRegistration(ctx context.Context, e *journal.Entry) (bool, error) {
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
	l, err := account.ParseList(e.List)
	if err != nil {
		return false, refused("%v", err)
	}
	if l.Version <= cur.List.Version {
		return false, nil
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

// replayReset applies a reset, or a restore that brought resets along.
func (s *Service) replayReset(ctx context.Context, cur *stored, e *journal.Entry) (bool, error) {
	keys, err := newKeys(e.Resets)
	if err != nil {
		return false, refused("%v", err)
	}
	// The database may have some of the resets, or all of them and an older list.
	resets := e.Resets
	if i := slices.IndexFunc(keys, func(k []byte) bool { return bytes.Equal(k, cur.AIK) }); i >= 0 {
		resets, keys = resets[i+1:], keys[i+1:]
	}
	if len(keys) == 0 {
		return s.replayRest(ctx, cur, e)
	}
	earlier, err := s.earlierKeys(ctx, cur)
	if err != nil {
		return false, err
	}
	if slices.ContainsFunc(earlier, func(k []byte) bool { return bytes.Equal(k, keys[len(keys)-1]) }) {
		return false, nil
	}
	out, err := s.verifyRestore(ctx, cur, resets, keys, wire.SignedList{List: e.List, Sig: e.ListSig}, e.Records)
	if wire.CodeOf(err) != "" {
		return false, refused("%v", err)
	}
	if err != nil {
		return false, err
	}
	return s.replayChange(ctx, cur, out.List, &db.ListChange{
		List: listRow(wire.SignedList{List: e.List, Sig: e.ListSig}, out.List), Add: newDevices(out.Added, e.Records),
		NewIdentity: &db.NewIdentity{
			AIK: out.Key, Resets: resetRows(resets),
			IntroToken: e.IntroToken, IntroTokenVer: e.IntroVer, ContactHash: e.ContactHash, ContactTokenVer: e.ContactVer,
		},
	})
}

// replayRest applies what came with a repair, if the account key is there
// already.
func (s *Service) replayRest(ctx context.Context, cur *stored, e *journal.Entry) (bool, error) {
	applied, err := s.replayList(ctx, cur, e)
	if err != nil {
		return false, err
	}
	k := db.DeviceKey{UserID: e.UserID}
	intro, err := tokenReplayed(s.store.PutIntroToken(ctx, k, e.IntroToken, e.IntroVer, nil), e.IntroVer, cur.IntroTokenVer)
	if err != nil {
		return false, err
	}
	// The tokens before it ended with the old key.
	contact, err := tokenReplayed(s.store.PutContactToken(ctx, k, e.ContactHash, e.ContactVer, true, s.now(), nil), e.ContactVer, cur.ContactTokenVer)
	return applied || intro || contact, err
}

func (s *Service) replayChange(ctx context.Context, cur *stored, next *account.List, c *db.ListChange) (bool, error) {
	cur.expect(c, next)
	err := s.store.ApplyList(ctx, c)
	return err == nil, err
}

func (s *Service) replayDeletion(ctx context.Context, cur *stored, e *journal.Entry) (bool, error) {
	id, err := account.ParseUserID(e.UserID)
	if err != nil {
		return false, err
	}
	// How old it is does not matter: it was accepted in time.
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
