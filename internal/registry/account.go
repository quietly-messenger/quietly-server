package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/journal"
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
	// With this answer a client finds out whether its own registration or
	// restore went through (§13.3).
	if err := s.Settle(ctx, userID); err != nil {
		return nil, err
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
		c.Release()
		return s.settled(ctx) // a repeat after a lost response
	}
	next, added, err := account.VerifyNextList(cur.AIK, cur.list, in.List, in.Sig, rawRecords(in.Records))
	if err != nil {
		return verifyError(err, "device list")
	}
	if err := s.checkIssued(next); err != nil {
		return err
	}
	if next.Primary() != c.DeviceID {
		return invalid("the primary device changes only by a restore")
	}
	if err := s.checkDevices(cur.list, next); err != nil {
		return err
	}
	ch := &change{
		entry: &journal.Entry{
			Type: journal.List, UserID: cur.UserID, List: in.List, ListSig: in.Sig,
			Records: allRecords(cur, next, in.Records),
		},
		release: c.Release,
		charges: charges("list", c.UserID, c.DeviceID, deviceChanges, keyLists),
	}
	return s.apply(ctx, cur, next, &db.ListChange{
		List: listRow(in.SignedList, next), Add: newDevices(added, in.Records), Entry: s.note(ch, nil),
	}, ch)
}

func rawRecords(in []wire.Bytes) [][]byte {
	out := make([][]byte, len(in))
	for i, b := range in {
		out[i] = b
	}
	return out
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
	ch := &change{
		entry:   &journal.Entry{Type: journal.Intro, UserID: c.UserID, IntroToken: in.Token, IntroVer: in.Ver},
		release: c.Release,
		charges: charges("intro", c.UserID, c.DeviceID, deviceChanges, keyTokens),
	}
	err := s.store.PutIntroToken(ctx, callerKey(c), in.Token, in.Ver, s.note(ch, nil))
	return versionError(s.done(ctx, ch, err), staleVersion)
}

// PutContactToken serves PUT /v2/account/contact-token.
func (s *Service) PutContactToken(ctx context.Context, c *reqauth.Caller, in *wire.PutContactToken) error {
	if len(in.Hash) != tokenSize {
		return invalid("hash must be %d bytes", tokenSize)
	}
	until := s.now().Add(s.cfg.TokenOverlap)
	ch := &change{
		entry: &journal.Entry{
			Type: journal.Contact, UserID: c.UserID, ContactHash: in.Hash, ContactVer: in.Ver,
			StopPrevious: in.StopPrevious, Until: until.UnixMilli(),
		},
		release: c.Release,
		charges: charges("contact", c.UserID, c.DeviceID, deviceChanges, keyTokens),
	}
	err := s.store.PutContactToken(ctx, callerKey(c), in.Hash, in.Ver, in.StopPrevious, until, s.note(ch, nil))
	return versionError(s.done(ctx, ch, err), staleVersion)
}

const staleVersion = "the token version must follow the stored one"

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
	manifest, push, err := s.store.DeviceState(ctx, callerKey(c))
	if err != nil {
		return nil, versionError(err, "")
	}
	fp, err := account.AccountFingerprint(c.Device.UserID, a.AIK)
	if err != nil {
		return nil, fmt.Errorf("stored account key: %w", err)
	}
	// Settle comes after reading what is shown.
	c.Release()
	if err := s.Settle(ctx, c.UserID); err != nil {
		return nil, err
	}
	list, intro := account.ListHash(a.List.Raw), sha256.Sum256(a.IntroToken)
	return &wire.AccountState{
		V: wire.Version, Username: a.Username, AccountFP: fp[:],
		ListVersion: a.List.Version, ListHash: list[:],
		IntroTokenVer: a.IntroTokenVer, IntroTokenHash: intro[:],
		ContactTokenVer: a.ContactTokenVer, ContactTokenHash: a.ContactHash,
		ManifestID: manifest, StartCounter: before, PushActive: push,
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
	hold := s.now().Add(s.cfg.UsernameHold)
	ch := &change{release: c.Release, entry: &journal.Entry{
		Type: journal.Delete, UserID: cur.UserID, StatementTS: in.TimestampMs, StatementSig: in.Sig, Until: hold.UnixMilli(),
	}}
	devices, err := s.store.DeleteAccount(ctx, cur.UserID, c.DeviceID, cur.AIK, int64(in.TimestampMs), in.Sig, hold, s.note(ch, nil))
	if err == nil && s.events != nil {
		s.events.DevicesRemoved(cur.UserID, devices)
	}
	err = s.done(ctx, ch, err)
	if errors.Is(err, db.ErrConflict) || errors.Is(err, db.ErrNotFound) {
		return wire.Errorf(wire.CodeListConflict, "the account changed meanwhile")
	}
	return err
}

// Listed reports whether a device is still in the current list, and not another
// one with its id.
func (s *Service) Listed(ctx context.Context, c *reqauth.Caller) bool {
	d, _, err := s.store.DeviceForAuth(ctx, c.UserID, c.DeviceID)
	if err != nil {
		return false
	}
	rec, err := account.ParseRecord(d.Record)
	return err == nil && bytes.Equal(rec.DSK, c.Device.DSK)
}
