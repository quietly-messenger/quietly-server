package registry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/journal"
	"github.com/quietly-messenger/quietly-server/internal/reqauth"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Restore serves POST /v2/account/restore: a device becomes the primary, normally
// in place of the old one. What authorises it is the account key's signature on the
// list, which the recovery code gives (§3.5). Other linked devices stay or go as
// the user chose.
//
// With reset statements it repairs an account on a server that was set back to
// an older state (§14.2): the whole chain of keys and the list are replaced in
// one step.
func (s *Service) Restore(ctx context.Context, q *reqauth.Request, in *wire.Restore) error {
	// What the device says of itself is checked before the account is read.
	own, err := s.ownRecord(ctx, q, in)
	if err != nil {
		return err
	}
	dev, err := s.signer(q, own)
	if err != nil {
		return err
	}
	var keys [][]byte
	if len(in.Resets) > 0 {
		if keys, err = newKeys(in.Resets); err != nil {
			return verifyError(err, "reset statement")
		}
		if in.IntroToken == nil || in.ContactToken == nil || in.IntroToken.Ver == 0 || in.ContactToken.Ver == 0 ||
			len(in.IntroToken.Token) != tokenSize || len(in.ContactToken.Hash) != tokenSize {
			return invalid("with resets, both tokens of %d bytes and their versions are needed", tokenSize)
		}
	}
	err = s.tryRestore(ctx, in, dev, own, keys)
	if wire.CodeOf(err) == wire.CodeListConflict {
		// Perhaps the same request was running at the same time and won. Then
		// this one is its repeat.
		err = s.tryRestore(ctx, in, dev, own, keys)
	}
	return err
}

// ownRecord is the record of the device that signed the request: it comes with
// the request if the server may not know the device, or it is stored.
func (s *Service) ownRecord(ctx context.Context, q *reqauth.Request, in *wire.Restore) ([]byte, error) {
	if len(in.Record) > 0 {
		return in.Record, nil
	}
	for _, raw := range in.Records {
		if rec, err := account.ParseRecord(raw); err == nil && rec.DeviceID == q.DeviceID && rec.UserID.String() == q.UserID {
			return raw, nil
		}
	}
	d, _, err := s.store.DeviceForAuth(ctx, q.UserID, q.DeviceID)
	if errors.Is(err, db.ErrNotFound) {
		return nil, wire.Errorf(wire.CodeDeviceUnknown, "device is not in the current list")
	}
	if err != nil {
		return nil, err
	}
	return d.Record, nil
}

func (s *Service) tryRestore(ctx context.Context, in *wire.Restore, dev *account.Device, own []byte, keys [][]byte) error {
	cur, err := s.load(ctx, dev.UserID.String())
	if err != nil {
		return err
	}
	key := cur.AIK
	if len(keys) > 0 {
		key = keys[len(keys)-1]
	}
	if bytes.Equal(key, cur.AIK) && bytes.Equal(in.List, cur.List.Raw) && cur.List.Primary == dev.DeviceID && cur.hasRecord(dev.DeviceID, own) {
		return s.settled(ctx) // a repeat after a lost response
	}

	records := cur.lacking(in, own, len(keys) > 0)
	out, err := s.verifyRestore(ctx, cur, in.Resets, keys, in.SignedList, records)
	if err != nil {
		return err
	}
	// Statements, lists and records are public. Without this, a removed device
	// could send an old list in which it still exists.
	if out.Signer.DeviceID != dev.DeviceID || !bytes.Equal(out.Signer.DSK, dev.DSK) {
		return invalid("only the primary device of the new list can send it")
	}
	if err := s.checkIssued(out.List); err != nil {
		return err
	}
	c := &db.ListChange{List: listRow(in.SignedList, out.List), Add: newDevices(out.Added, records)}
	for i := range c.Add {
		// Devices that only come back upload their manifests themselves. A fresh
		// installation brings its first one.
		if c.Add[i].ID != dev.DeviceID || len(in.Record) == 0 && len(in.Manifest) == 0 {
			continue
		}
		if c.Add[i].Manifest, err = s.checkManifest(dev, in.SignedManifest); err != nil {
			return err
		}
	}
	ch := &change{entry: &journal.Entry{Type: journal.List, UserID: cur.UserID, List: in.List, ListSig: in.SignedList.Sig}}
	if out.KeyChanged {
		// The account had these devices already, so a limit that was lowered since
		// does not count.
		ch.charges = resetCharges(cur.UserID)
		ch.entry.Type, ch.entry.Resets, ch.entry.Records = journal.Reset, in.Resets, records
		ch.entry.IntroToken, ch.entry.IntroVer = in.IntroToken.Token, in.IntroToken.Ver
		ch.entry.ContactHash, ch.entry.ContactVer = in.ContactToken.Hash, in.ContactToken.Ver
		c.NewIdentity = &db.NewIdentity{
			AIK: out.Key, Resets: resetRows(in.Resets),
			IntroToken: in.IntroToken.Token, IntroTokenVer: in.IntroToken.Ver,
			ContactHash: in.ContactToken.Hash, ContactTokenVer: in.ContactToken.Ver,
		}
	} else {
		ch.entry.Records = allRecords(cur, out.List, records)
		ch.charges = restoreCharges(cur.UserID)
		if err := s.checkDevices(cur.list, out.List); err != nil {
			return err
		}
	}
	c.Entry = s.note(ch, nil)
	return s.replace(ctx, cur, out.List, c, ch)
}

// lacking are the records of a request that the server needs: all of them with a
// new account key, and otherwise those of devices that it does not know. The
// same one may come twice, as the device's own and in the list.
func (a *stored) lacking(in *wire.Restore, own []byte, all bool) []wire.Bytes {
	given := in.Records
	if len(in.Record) > 0 {
		given = append([]wire.Bytes{in.Record}, slices.DeleteFunc(slices.Clone(given), func(r wire.Bytes) bool { return bytes.Equal(r, own) })...)
	}
	if all {
		return given
	}
	return slices.DeleteFunc(slices.Clone(given), func(raw wire.Bytes) bool {
		rec, err := account.ParseRecord(raw)
		return err == nil && a.hasRecord(rec.DeviceID, raw)
	})
}

// verifyRestore checks a restore against the account. keys are those that the
// resets lead to.
func (s *Service) verifyRestore(ctx context.Context, cur *stored, resets []wire.ResetStatement, keys [][]byte, l wire.SignedList, records []wire.Bytes) (*account.Restored, error) {
	r := &account.Restore{Key: cur.AIK, Current: cur.list, List: l.List, ListSig: l.Sig, Records: rawRecords(records)}
	for _, d := range cur.Devices {
		r.Stored = append(r.Stored, d.Record)
	}
	for _, in := range resets {
		r.Resets = append(r.Resets, account.SignedReset{Statement: in.Statement, Signature: in.Sig})
	}
	if len(resets) > 0 {
		// First what is cheap: the history can be long, and VerifyRestore checks
		// all of it. Nobody without the stored key gets past this.
		first, err := r.Resets[0].Verify()
		if err != nil {
			return nil, verifyError(err, "reset statement")
		}
		if !bytes.Equal(first.OldKey, cur.AIK) {
			return nil, wire.Errorf(wire.CodeListConflict, "the account has another key by now")
		}
		if r.Chain, err = s.chain(ctx, cur, keys); err != nil {
			return nil, err
		}
	}
	out, err := account.VerifyRestore(r)
	if err != nil {
		return nil, verifyError(err, "restore")
	}
	return out, nil
}

// Reset serves POST /v2/account/reset (§3.6). The old account key authorises it
// with its statement, and the new device signs the request. Everything of the
// old identity ends: devices, tokens and the old key itself.
func (s *Service) Reset(ctx context.Context, q *reqauth.Request, in *wire.Reset) (*wire.ResetDone, error) {
	if len(in.IntroToken) != tokenSize || len(in.ContactToken.Hash) != tokenSize {
		return nil, invalid("tokens must be %d bytes", tokenSize)
	}
	dev, err := s.signer(q, in.Record)
	if err != nil {
		return nil, err
	}
	reset := &account.SignedReset{Statement: in.Reset.Statement, Signature: in.Reset.Sig}
	st, err := reset.Verify()
	if err != nil {
		return nil, verifyError(err, "reset statement")
	}
	out, err := s.tryReset(ctx, in, dev, reset, st)
	if wire.CodeOf(err) == wire.CodeListConflict {
		// As in Restore.
		out, err = s.tryReset(ctx, in, dev, reset, st)
	}
	return out, err
}

func (s *Service) tryReset(ctx context.Context, in *wire.Reset, dev *account.Device, reset *account.SignedReset, st *account.Reset) (*wire.ResetDone, error) {
	cur, err := s.load(ctx, dev.UserID.String())
	if err != nil {
		return nil, err
	}
	if bytes.Equal(st.NewKey, cur.AIK) && bytes.Equal(in.List, cur.List.Raw) && cur.hasRecord(dev.DeviceID, in.Record) {
		// A repeat after a lost response.
		if err := s.settled(ctx); err != nil {
			return nil, err
		}
		return &wire.ResetDone{V: wire.Version, IntroTokenVer: cur.IntroTokenVer, ContactTokenVer: cur.ContactTokenVer}, nil
	}
	if !bytes.Equal(st.OldKey, cur.AIK) {
		return nil, wire.Errorf(wire.CodeListConflict, "the account has another key by now")
	}
	m, err := s.checkManifest(dev, in.SignedManifest)
	if err != nil {
		return nil, err
	}
	history, err := s.chain(ctx, cur, [][]byte{st.NewKey})
	if err != nil {
		return nil, err
	}
	// The list has one device, that of in.Record, which signed the request.
	next, _, err := account.VerifyReset(history, cur.AIK, st.NewKey, cur.list, reset, in.List, in.SignedList.Sig, in.Record)
	if err != nil {
		return nil, verifyError(err, "reset")
	}
	if err := s.checkIssued(next); err != nil {
		return nil, err
	}
	statement := []wire.ResetStatement{in.Reset}
	n := &db.NewIdentity{
		AIK: st.NewKey, Resets: resetRows(statement),
		IntroToken: in.IntroToken, ContactHash: in.ContactToken.Hash,
	}
	ch := &change{charges: resetCharges(cur.UserID), entry: &journal.Entry{
		Type: journal.Reset, UserID: cur.UserID, Resets: statement,
		List: in.List, ListSig: in.SignedList.Sig, Records: []wire.Bytes{in.Record},
		IntroToken: in.IntroToken, ContactHash: in.ContactToken.Hash,
	}}
	if err := s.replace(ctx, cur, next, &db.ListChange{
		List:        listRow(in.SignedList, next),
		Add:         []db.NewDevice{{Device: db.Device{ID: dev.DeviceID, Record: in.Record}, Manifest: m}},
		NewIdentity: n,
		Entry:       s.note(ch, func() { ch.entry.IntroVer, ch.entry.ContactVer = n.IntroTokenVer, n.ContactTokenVer }),
	}, ch); err != nil {
		return nil, err
	}
	return &wire.ResetDone{V: wire.Version, IntroTokenVer: n.IntroTokenVer, ContactTokenVer: n.ContactTokenVer}, nil
}

// newKeys are the account keys that statements lead to. It checks no signature.
func newKeys(resets []wire.ResetStatement) ([][]byte, error) {
	if len(resets) == 0 {
		return nil, errors.New("no reset statement")
	}
	out := make([][]byte, len(resets))
	for i, r := range resets {
		st, err := account.ParseReset(r.Statement)
		if err != nil {
			return nil, err
		}
		out[i] = st.NewKey
	}
	return out, nil
}

func resetRows(in []wire.ResetStatement) []db.Reset {
	out := make([]db.Reset, len(in))
	for i, r := range in {
		out[i] = db.Reset{Statement: r.Statement, Sig: r.Sig}
	}
	return out
}

// chain returns the stored resets, after checking that the next keys may follow:
// clients refuse a chain that is too long or in which a key comes twice.
func (s *Service) chain(ctx context.Context, cur *stored, next [][]byte) ([]account.SignedReset, error) {
	history, err := s.store.ResetHistory(ctx, cur.UserID)
	if err != nil {
		return nil, err
	}
	if len(history)+len(next) > account.MaxResets {
		return nil, wire.Errorf(wire.CodeForbidden, "the account was reset too often; create a new one")
	}
	out := make([]account.SignedReset, len(history))
	for i, r := range history {
		st, err := account.ParseReset(r.Statement)
		if err != nil {
			return nil, fmt.Errorf("stored reset statement: %w", err)
		}
		if i == len(history)-1 && !bytes.Equal(st.NewKey, cur.AIK) {
			return nil, wire.Errorf(wire.CodeListConflict, "the account changed meanwhile")
		}
		if slices.ContainsFunc(next, func(k []byte) bool { return bytes.Equal(k, st.OldKey) }) {
			return nil, invalid("the account had this key before")
		}
		out[i] = account.SignedReset{Statement: r.Statement, Signature: r.Sig}
	}
	return out, nil
}
