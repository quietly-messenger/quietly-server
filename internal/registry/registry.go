// Package registry holds the accounts of protocol v2: registration, signed
// device lists, prekeys, delivery tokens, restore and deletion
// (api/v2/PROTOCOL.md §3, §4, §11.1, §13).
//
// The server checks signatures here to keep honest clients out of trouble and
// to stop strangers. Contacts do not rely on any of it: they verify the same
// signatures themselves.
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
	"github.com/quietly-messenger/quietly-server/internal/quota"
	"github.com/quietly-messenger/quietly-server/internal/reqauth"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Mode says who may create an account (§13).
type Mode string

// The registration modes.
const (
	ModeOpen   Mode = "open"
	ModeInvite Mode = "invite"
	ModeClosed Mode = "closed"

	// DefaultMode applies until the operator chooses one.
	DefaultMode = ModeInvite
)

// ParseMode checks a mode name.
func ParseMode(s string) (Mode, error) {
	switch m := Mode(s); m {
	case ModeOpen, ModeInvite, ModeClosed:
		return m, nil
	}
	return "", errors.New("unknown registration mode")
}

// CurrentMode reads the mode. A value that this version does not know counts
// as closed.
func CurrentMode(ctx context.Context, store *db.Store) (Mode, error) {
	v, err := store.RegistrationMode(ctx)
	if err != nil {
		return "", err
	}
	if v == "" {
		return DefaultMode, nil
	}
	m, err := ParseMode(v)
	if err != nil {
		return ModeClosed, nil //nolint:nilerr // fail closed
	}
	return m, nil
}

// Config holds the parameters of §17 that matter here.
type Config struct {
	PowSecret    []byte // survives restarts
	PowBits      int
	PowWindow    time.Duration
	MaxDevices   int
	TokenOverlap time.Duration
	UsernameHold time.Duration
}

// Events tells the connections of devices about changes of an account.
type Events interface {
	// DevicesRemoved is called after devices left the signed list.
	DevicesRemoved(userID string, devices []uint16)
	// ListChanged is called after an account got a new device list.
	ListChanged(userID string, version uint32)
}

// Service implements the account endpoints.
type Service struct {
	store   *db.Store
	auth    *reqauth.Auth
	cfg     Config
	events  Events
	journal Journal
	changes *quota.Counter
	now     func() time.Time
}

// New returns a Service. events may be nil.
func New(store *db.Store, auth *reqauth.Auth, cfg Config, events Events) *Service {
	return &Service{store: store, auth: auth, cfg: cfg, events: events, changes: quota.NewCounter(24 * time.Hour), now: time.Now}
}

func (s *Service) changed(userID string, version uint32, removed []uint16) {
	if s.events == nil {
		return
	}
	if len(removed) > 0 {
		s.events.DevicesRemoved(userID, removed)
	}
	s.events.ListChanged(userID, version)
}

// verifyError turns an error of the account package into a protocol error.
func verifyError(err error, what string) error {
	switch {
	case errors.Is(err, account.ErrListOlder):
		return wire.Errorf(wire.CodeListConflict, "the version must be higher than the stored one")
	case errors.Is(err, account.ErrSuite):
		return wire.Errorf(wire.CodeSuiteUnsupported, "%s: suite not supported", what)
	case errors.Is(err, account.ErrSignature):
		return wire.Errorf(wire.CodeSignatureInvalid, "%s: a signature does not verify", what)
	default:
		return invalid("%s: %v", what, err)
	}
}

func invalid(format string, args ...any) error {
	return wire.Errorf(wire.CodeInvalidPayload, format, args...)
}

// maxAhead is how far ahead of the server's clock a new list may be dated. One
// from a clock that is far ahead would stay the newest until that time has come
// (§3.3).
const maxAhead = 5 * time.Minute

func (s *Service) checkIssued(l *account.List) error {
	if l.IssuedAt > uint64(s.now().Add(maxAhead).UnixMilli()) {
		return wire.Errorf(wire.CodeTimestampOutOfWindow, "the device list is dated in the future")
	}
	return nil
}

// checkDevices applies the operator's device limit, which may be lower than
// the five that fit into a list. An account that has more, because the limit
// was lowered, can still remove some or sign the same ones again.
func (s *Service) checkDevices(cur, next *account.List) error {
	if n := len(next.Entries); n > s.cfg.MaxDevices && n > len(cur.Entries) {
		return wire.Errorf(wire.CodeDeviceLimitReached, "at most %d devices per account", s.cfg.MaxDevices)
	}
	return nil
}

// manifestRow checks a verified manifest's date and the one-time prekeys that
// came with it, and returns what is stored.
func (s *Service) manifestRow(m *account.Manifest, in wire.SignedManifest) (*db.Manifest, error) {
	// Nobody would accept a manifest outside these dates (§4.3), so it is
	// better refused now.
	now := uint64(s.now().UnixMilli())
	if m.CreatedAt > now+account.ManifestFutureMS || m.CreatedAt+account.ManifestMaxAgeMS < now {
		return nil, invalid("prekey manifest is dated outside the accepted range")
	}
	if len(in.OneTime) != len(m.OneTime) {
		return nil, invalid("one-time prekeys do not match the manifest")
	}
	out := &db.Manifest{ID: m.ManifestID, Raw: in.Manifest, Sig: in.Sig}
	seen := map[uint32]bool{}
	for _, k := range in.OneTime {
		if _, err := m.OneTimeKey(k.ID, k.Key); err != nil || seen[k.ID] {
			return nil, invalid("one-time prekeys do not match the manifest")
		}
		seen[k.ID] = true
		out.OneTime = append(out.OneTime, db.Prekey{ID: k.ID, Key: k.Key})
	}
	return out, nil
}

func listRow(in wire.SignedList, l *account.List) db.List {
	return db.List{Raw: in.List, Sig: in.Sig, Version: l.Version, NextDeviceID: l.NextDeviceID, Primary: l.Primary()}
}

// stored is an account as the database has it, with its list parsed.
type stored struct {
	*db.Identity
	list *account.List
}

// hasRecord reports whether the account has a device with exactly this record.
func (a *stored) hasRecord(id uint16, record []byte) bool {
	return slices.ContainsFunc(a.Devices, func(d db.Device) bool { return d.ID == id && bytes.Equal(d.Record, record) })
}

func (s *Service) load(ctx context.Context, userID string) (*stored, error) {
	id, err := s.store.AccountWithDevices(ctx, userID)
	if err != nil {
		return nil, identityError(err)
	}
	l, err := account.ParseList(id.List.Raw)
	if err != nil {
		return nil, fmt.Errorf("stored device list: %w", err)
	}
	return &stored{Identity: id, list: l}, nil
}

// expect makes c a change from cur to next. With a new account key, all devices
// of the old one go, also one whose id comes back.
func (a *stored) expect(c *db.ListChange, next *account.List) {
	c.UserID, c.ExpectAIK, c.ExpectVersion = a.UserID, a.AIK, a.List.Version
	c.Remove = a.list.Removed(next)
	if c.NewIdentity != nil {
		c.Remove = a.list.Removed(&account.List{})
	}
}

// replace is apply for a restore or a reset, after which another device may have
// the id of one that is gone. What the old one still asks is finished first, and
// its connections are closed.
func (s *Service) replace(ctx context.Context, cur *stored, next *account.List, c *db.ListChange, ch *change) error {
	err := func() error {
		defer s.auth.Exclusive(cur.UserID)()
		return s.change(ctx, cur, next, c)
	}()
	return s.applied(ctx, ch, err)
}

// apply stores a list that was checked against cur. It fails if somebody else
// changed the account in the meantime.
func (s *Service) apply(ctx context.Context, cur *stored, next *account.List, c *db.ListChange, ch *change) error {
	return s.applied(ctx, ch, s.change(ctx, cur, next, c))
}

func (s *Service) change(ctx context.Context, cur *stored, next *account.List, c *db.ListChange) error {
	cur.expect(c, next)
	if err := s.store.ApplyList(ctx, c); err != nil {
		return err
	}
	s.changed(cur.UserID, c.List.Version, c.Remove)
	return nil
}

func (s *Service) applied(ctx context.Context, ch *change, err error) error {
	err = s.done(ctx, ch, err)
	if errors.Is(err, db.ErrConflict) || errors.Is(err, db.ErrNotFound) {
		return wire.Errorf(wire.CodeListConflict, "the account changed meanwhile")
	}
	return err
}
