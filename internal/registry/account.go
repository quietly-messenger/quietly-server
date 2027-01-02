package registry

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/reqauth"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

func identityError(err error) error {
	if errors.Is(err, db.ErrNotFound) {
		return wire.Errorf(wire.CodeUserNotFound, "user not found")
	}
	return err
}

// IdentityByUsername serves GET /v2/users/{username}.
func (s *Service) IdentityByUsername(ctx context.Context, username string) (*wire.Identity, error) {
	if !account.ValidUsername(username) {
		return nil, wire.Errorf(wire.CodeUserNotFound, "user not found")
	}
	id, err := s.store.IdentityByUsername(ctx, username)
	if err != nil {
		return nil, identityError(err)
	}
	return identity(id), nil
}

// IdentityByID serves GET /v2/identity/{user_id}.
func (s *Service) IdentityByID(ctx context.Context, userID string) (*wire.Identity, error) {
	if !validUserID(userID) {
		return nil, wire.Errorf(wire.CodeUserNotFound, "user not found")
	}
	id, err := s.store.IdentityByID(ctx, userID)
	if err != nil {
		return nil, identityError(err)
	}
	return identity(id), nil
}

func identity(id *db.Identity) *wire.Identity {
	out := &wire.Identity{
		V: wire.Version, UserID: id.UserID, Username: id.Username,
		AIK:        id.AIK,
		Resets:     []wire.ResetStatement{},
		IntroToken: id.IntroToken,
		SignedList: wire.SignedList{List: id.List.Raw, Sig: id.List.Sig},
	}
	for _, d := range id.Devices {
		out.Records = append(out.Records, d.Record)
	}
	for _, r := range id.Resets {
		out.Resets = append(out.Resets, wire.ResetStatement{Statement: r.Statement, Sig: r.Sig})
	}
	return out
}

// Bundle serves GET /v2/identity/{user_id}/devices/{id}/bundle.
func (s *Service) Bundle(ctx context.Context, userID string, deviceID uint16) (*wire.Bundle, error) {
	if !validUserID(userID) {
		return nil, wire.Errorf(wire.CodeUserNotFound, "user not found")
	}
	b, err := s.store.Bundle(ctx, userID, deviceID, s.now())
	switch {
	case errors.Is(err, db.ErrNoManifest):
		return nil, wire.Errorf(wire.CodeDeviceNotReady, "device has not uploaded its prekeys yet")
	case errors.Is(err, db.ErrNotFound):
		return nil, wire.Errorf(wire.CodeDeviceUnknown, "device unknown")
	case err != nil:
		return nil, err
	}
	out := &wire.Bundle{
		V: wire.Version, UserID: userID, DeviceID: deviceID, Suite: wire.Suite, Manifest: b.Manifest, Sig: b.Sig,
	}
	if b.OneTime != nil {
		out.OneTime = &wire.Prekey{ID: b.OneTime.ID, Key: b.OneTime.Key}
	}
	return out, nil
}

func validUserID(s string) bool {
	_, err := account.ParseUserID(s)
	return err == nil
}

// PutDeviceList serves PUT /v2/device-list: the primary device adds or removes
// devices, or signs the same ones again (§3.3).
func (s *Service) PutDeviceList(ctx context.Context, c *reqauth.Caller, in *wire.PutDeviceList) error {
	if !c.Primary {
		return wire.Errorf(wire.CodeForbidden, "only the primary device publishes the device list")
	}
	cur, err := s.load(ctx, c.UserID)
	if err != nil {
		return err
	}
	if bytes.Equal(in.List, cur.List.Raw) {
		return nil // a repeat after a lost response
	}
	next, added, err := account.VerifyNextList(cur.AIK, cur.list, in.List, in.Sig, rawRecords(in.Records))
	if err != nil {
		return verifyError(err, "device list")
	}
	if next.Primary() != c.DeviceID {
		return invalid("the primary device changes only by a restore")
	}
	if err := s.checkDevices(cur.list, next); err != nil {
		return err
	}
	change := &db.ListChange{List: listRow(in.SignedList, next)}
	for i, d := range added {
		change.Add = append(change.Add, db.NewDevice{Device: db.Device{ID: d.DeviceID, Record: in.Records[i]}})
	}
	return s.apply(ctx, cur, next, change)
}

func rawRecords(in []wire.Bytes) [][]byte {
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = b
	}
	return out
}

// Restore serves POST /v2/account/restore: a device that holds the recovery
// code becomes the primary in place of the old one (§3.5). What authorises it
// is the account key's signature on the list. Other linked devices stay or go
// as the user chose.
func (s *Service) Restore(ctx context.Context, q *reqauth.Request, in *wire.Restore) error {
	// The device that signs is a linked one, or a fresh installation whose
	// record comes along. What it says is checked before the account is read.
	fresh := len(in.Record) > 0
	raw := []byte(in.Record)
	if !fresh {
		d, _, err := s.store.DeviceForAuth(ctx, q.UserID, q.DeviceID)
		if errors.Is(err, db.ErrNotFound) {
			return wire.Errorf(wire.CodeDeviceUnknown, "device is not in the current list")
		}
		if err != nil {
			return err
		}
		raw = d.Record
	}
	dev, err := s.signer(q, raw)
	if err != nil {
		return err
	}
	cur, err := s.load(ctx, q.UserID)
	if err != nil {
		return err
	}
	if bytes.Equal(in.List, cur.List.Raw) && cur.List.Primary == q.DeviceID && cur.hasRecord(q.DeviceID, raw) {
		return nil // a repeat after a lost response
	}

	var records [][]byte
	if fresh {
		records = [][]byte{raw}
	}
	next, _, err := account.VerifyRestore(cur.AIK, cur.list, in.List, in.SignedList.Sig, records, q.DeviceID)
	if err != nil {
		return verifyError(err, "restore")
	}
	if err := s.checkDevices(cur.list, next); err != nil {
		return err
	}
	change := &db.ListChange{List: listRow(in.SignedList, next)}
	if fresh {
		m, err := s.checkManifest(dev, in.SignedManifest)
		if err != nil {
			return err
		}
		change.Add = []db.NewDevice{{Device: db.Device{ID: dev.DeviceID, Record: raw}, Manifest: m}}
	}
	return s.apply(ctx, cur, next, change)
}

// Reset serves POST /v2/account/reset (§3.6). The old account key authorises it
// with its statement, and the new device signs the request. Everything of the
// old identity ends: devices, tokens and the old key itself.
func (s *Service) Reset(ctx context.Context, q *reqauth.Request, in *wire.Reset) (*wire.ResetDone, error) {
	if len(in.IntroToken) != tokenSize || len(in.ContactToken.Hash) != tokenSize {
		return nil, invalid("tokens must be %d bytes", tokenSize)
	}
	if _, err := s.signer(q, in.Record); err != nil {
		return nil, err
	}
	reset := &account.SignedReset{Statement: in.Reset.Statement, Signature: in.Reset.Sig}
	st, err := reset.Verify()
	if err != nil {
		return nil, verifyError(err, "reset statement")
	}
	out, err := s.tryReset(ctx, q, in, reset, st)
	if wire.CodeOf(err) == wire.CodeListConflict {
		// Perhaps the same request was running at the same time and won. Then
		// this one is its repeat.
		out, err = s.tryReset(ctx, q, in, reset, st)
	}
	return out, err
}

func (s *Service) tryReset(ctx context.Context, q *reqauth.Request, in *wire.Reset, reset *account.SignedReset, st *account.Reset) (*wire.ResetDone, error) {
	cur, err := s.load(ctx, q.UserID)
	if err != nil {
		return nil, err
	}
	if bytes.Equal(st.NewKey, cur.AIK) && bytes.Equal(in.List, cur.List.Raw) && cur.hasRecord(q.DeviceID, in.Record) {
		// A repeat after a lost response.
		return &wire.ResetDone{V: wire.Version, IntroTokenVer: cur.IntroTokenVer, ContactTokenVer: cur.ContactTokenVer}, nil
	}
	if !bytes.Equal(st.OldKey, cur.AIK) {
		return nil, wire.Errorf(wire.CodeListConflict, "the account has another key by now")
	}
	// First what is cheap: the history can be long, and VerifyReset checks all
	// of it.
	_, added, err := account.VerifyNextList(st.NewKey, cur.list, in.List, in.SignedList.Sig, [][]byte{in.Record})
	if err != nil {
		return nil, verifyError(err, "reset")
	}
	if len(added) != 1 {
		return nil, invalid("a reset adds one device")
	}
	m, err := s.checkManifest(added[0], in.SignedManifest)
	if err != nil {
		return nil, err
	}
	history, err := s.store.ResetHistory(ctx, cur.UserID)
	if err != nil {
		return nil, err
	}
	if err := checkChain(history, cur.AIK, st.NewKey); err != nil {
		return nil, err
	}
	chain := make([]account.SignedReset, len(history))
	for i, r := range history {
		chain[i] = account.SignedReset{Statement: r.Statement, Signature: r.Sig}
	}
	next, dev, err := account.VerifyReset(chain, cur.AIK, st.NewKey, cur.list, reset, in.List, in.SignedList.Sig, in.Record)
	if err != nil {
		return nil, verifyError(err, "reset")
	}
	change := &db.ListChange{
		List: listRow(in.SignedList, next),
		Add:  []db.NewDevice{{Device: db.Device{ID: dev.DeviceID, Record: in.Record}, Manifest: m}},
		NewIdentity: &db.NewIdentity{
			AIK: st.NewKey, Reset: db.Reset{Statement: in.Reset.Statement, Sig: in.Reset.Sig},
			IntroToken: in.IntroToken, ContactHash: in.ContactToken.Hash,
		},
	}
	if err := s.apply(ctx, cur, next, change); err != nil {
		return nil, err
	}
	return &wire.ResetDone{V: wire.Version, IntroTokenVer: change.NewIdentity.IntroTokenVer, ContactTokenVer: change.NewIdentity.ContactTokenVer}, nil
}

// signer checks that q was signed by the device that a record describes.
func (s *Service) signer(q *reqauth.Request, record []byte) (*account.Device, error) {
	rec, err := account.ParseRecord(record)
	if err != nil {
		return nil, verifyError(err, "device record")
	}
	dev := &account.Device{UserID: rec.UserID, DeviceID: rec.DeviceID, DSK: rec.DSK, IDK: rec.IDK}
	return dev, s.verifyAs(q, dev)
}

// checkChain keeps the chain of account keys one that clients follow: it has a
// limited length, and no key comes twice. cur is the key that the account had a
// moment ago.
func checkChain(resets []db.Reset, cur, next []byte) error {
	if n := len(resets); n > 0 {
		last, err := account.ParseReset(resets[n-1].Statement)
		if err != nil {
			return fmt.Errorf("stored reset statement: %w", err)
		}
		if !bytes.Equal(last.NewKey, cur) {
			return wire.Errorf(wire.CodeListConflict, "the account changed meanwhile")
		}
	}
	if len(resets) >= account.MaxResets {
		return wire.Errorf(wire.CodeForbidden, "the account was reset too often; create a new one")
	}
	for _, r := range resets {
		old, err := account.ParseReset(r.Statement)
		if err != nil {
			return fmt.Errorf("stored reset statement: %w", err)
		}
		if bytes.Equal(old.OldKey, next) {
			return invalid("the account had this key before")
		}
	}
	return nil
}

func (s *Service) checkManifest(d *account.Device, in wire.SignedManifest) (*db.Manifest, error) {
	m, err := account.VerifyManifest(d, in.Manifest, in.Sig)
	if err != nil {
		return nil, verifyError(err, "prekey manifest")
	}
	return s.manifestRow(m, in)
}

// PutPrekeys serves PUT /v2/devices/self/prekeys.
func (s *Service) PutPrekeys(ctx context.Context, c *reqauth.Caller, in *wire.PutPrekeys) error {
	m, err := s.checkManifest(c.Device, in.SignedManifest)
	if err != nil {
		return err
	}
	return versionError(s.store.PutManifest(ctx, c.UserID, c.DeviceID, m), "manifest id must grow")
}

// PutIntroToken serves PUT /v2/account/intro-token.
func (s *Service) PutIntroToken(ctx context.Context, c *reqauth.Caller, in *wire.PutIntroToken) error {
	if len(in.Token) != tokenSize {
		return invalid("token must be %d bytes", tokenSize)
	}
	return versionError(s.store.PutIntroToken(ctx, callerKey(c), in.Token, in.Ver), "token version must be one higher")
}

// PutContactToken serves PUT /v2/account/contact-token.
func (s *Service) PutContactToken(ctx context.Context, c *reqauth.Caller, in *wire.PutContactToken) error {
	if len(in.Hash) != tokenSize {
		return invalid("hash must be %d bytes", tokenSize)
	}
	return versionError(s.store.PutContactToken(ctx, callerKey(c), in.Hash, in.Ver, in.StopPrevious, s.now().Add(s.cfg.TokenOverlap)),
		"token version must be one higher")
}

func callerKey(c *reqauth.Caller) db.DeviceKey {
	return db.DeviceKey{UserID: c.UserID, DeviceID: c.DeviceID}
}

func versionError(err error, msg string) error {
	switch {
	case errors.Is(err, db.ErrConflict):
		return wire.Errorf(wire.CodeConflict, "%s", msg)
	case errors.Is(err, db.ErrNotFound):
		return wire.Errorf(wire.CodeDeviceRevoked, "device is not in the current list")
	}
	return err
}

// State serves GET /v2/account/state. A positive start raises the device's
// start counter (§14.2).
func (s *Service) State(ctx context.Context, c *reqauth.Caller, start uint64) (*wire.AccountState, error) {
	before, err := s.store.RaiseStartCounter(ctx, c.UserID, c.DeviceID, start)
	if err != nil {
		return nil, versionError(err, "")
	}
	a, err := s.store.Account(ctx, c.UserID)
	if err != nil {
		return nil, versionError(err, "")
	}
	push, err := s.store.PushActive(ctx, callerKey(c))
	if err != nil {
		return nil, versionError(err, "")
	}
	return &wire.AccountState{
		V: wire.Version, Username: a.Username,
		IntroTokenVer: a.IntroTokenVer, ContactTokenVer: a.ContactTokenVer,
		ListVersion: a.List.Version, StartCounter: before, PushActive: push,
	}, nil
}

// deleteWindow is how old a deletion statement may be when it arrives, so that
// one that was signed and not used cannot be used much later.
const deleteWindow = 5 * time.Minute

// Delete serves DELETE /v2/account (§3.7).
func (s *Service) Delete(ctx context.Context, c *reqauth.Caller, in *wire.DeleteAccount) error {
	cur, err := s.store.Account(ctx, c.UserID)
	if err != nil {
		return identityError(err)
	}
	now, window := uint64(s.now().UnixMilli()), uint64(deleteWindow.Milliseconds())
	if in.TimestampMs > now+window || in.TimestampMs+window < now {
		return wire.Errorf(wire.CodeTimestampOutOfWindow, "deletion statement is dated outside the window")
	}
	if err := account.VerifyDelete(cur.AIK, c.Device.UserID, in.TimestampMs, in.Sig); err != nil {
		return verifyError(err, "deletion statement")
	}
	devices, err := s.store.DeleteAccount(ctx, cur.UserID, c.DeviceID, cur.AIK, int64(in.TimestampMs), in.Sig, s.now().Add(s.cfg.UsernameHold))
	if errors.Is(err, db.ErrConflict) || errors.Is(err, db.ErrNotFound) {
		return wire.Errorf(wire.CodeListConflict, "the account changed meanwhile")
	}
	if err != nil {
		return err
	}
	if s.events != nil {
		s.events.DevicesRemoved(cur.UserID, devices)
	}
	return nil
}

// Listed reports whether a device is in the current list.
func (s *Service) Listed(ctx context.Context, userID string, deviceID uint16) bool {
	_, _, err := s.store.DeviceForAuth(ctx, userID, deviceID)
	return err == nil
}
