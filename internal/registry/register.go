package registry

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/pow"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/journal"
	"github.com/quietly-messenger/quietly-server/internal/reqauth"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// tokenSize is the size of every token and of every hash of one.
const tokenSize = 32

// PowParams returns a fresh challenge and the registration difficulty (§13.4).
func (s *Service) PowParams() (*wire.PowParams, error) {
	c, err := pow.NewChallenge(s.cfg.PowSecret, uint64(s.now().UnixMilli()))
	if err != nil {
		return nil, err
	}
	return &wire.PowParams{Challenge: c, Bits: s.cfg.PowBits, WindowMs: s.cfg.PowWindow.Milliseconds()}, nil
}

// Create makes an account with its first device. The checks run in the order
// of §13.3, which makes every guess cost a proof of work and keeps slow checks
// out of the transaction.
func (s *Service) Create(ctx context.Context, q *reqauth.Request, in *wire.CreateAccount) (*wire.AccountCreated, error) {
	// Shape.
	if !account.ValidUsername(in.Username) {
		return nil, wire.Errorf(wire.CodeUsernameInvalid, "username must be 3-32 characters of a-z, 0-9 and _")
	}
	if in.Pow.Nonce == nil || len(in.Pow.Challenge) == 0 {
		return nil, invalid("pow is missing")
	}
	if len(in.IntroToken) != tokenSize || len(in.ContactToken.Hash) != tokenSize || in.ContactToken.Ver != 1 {
		return nil, invalid("tokens must be %d bytes and start at version 1", tokenSize)
	}

	mode, err := CurrentMode(ctx, s.store)
	if err != nil {
		return nil, err
	}
	if mode == ModeClosed {
		return nil, wire.Errorf(wire.CodeRegistrationClosed, "registration is closed")
	}

	if err := s.spendPow(ctx, in); err != nil {
		return nil, err
	}

	acc, dev, err := s.checkNewAccount(q, in)
	if err != nil {
		return nil, err
	}

	var invite []byte
	if mode == ModeInvite {
		// A missing code is looked up like a wrong one.
		hash := sha256.Sum256(in.Invite)
		invite = hash[:]
	}
	ch := &change{entry: &journal.Entry{
		Type: journal.Register, UserID: acc.UserID, AIK: in.AIK,
		List: in.List, ListSig: in.SignedList.Sig, Records: []wire.Bytes{in.Record},
		IntroToken: in.IntroToken, IntroVer: acc.IntroTokenVer, ContactHash: in.ContactToken.Hash, ContactVer: acc.ContactTokenVer,
	}}
	switch err := s.done(ctx, ch, s.store.CreateAccount(ctx, acc, dev, invite, s.note(ch, nil))); {
	case errors.Is(err, db.ErrInviteInvalid):
		return nil, wire.Errorf(wire.CodeInviteInvalid, "the invite is not valid")
	case errors.Is(err, db.ErrUsernameTaken):
		return nil, wire.Errorf(wire.CodeUsernameTaken, "username taken")
	case errors.Is(err, db.ErrIDReserved):
		return nil, wire.Errorf(wire.CodeConflict, "an account with this key exists or existed")
	case err != nil:
		return nil, err
	}
	return &wire.AccountCreated{V: wire.Version, UserID: acc.UserID, DeviceID: dev.ID, Username: acc.Username}, nil
}

// spendPow checks the proof of work and marks it as used. That stays true
// whatever the later checks say.
func (s *Service) spendPow(ctx context.Context, in *wire.CreateAccount) error {
	issued, ok := pow.CheckChallenge(s.cfg.PowSecret, in.Pow.Challenge)
	if !ok {
		return wire.Errorf(wire.CodePowInvalid, "this server did not issue the challenge")
	}
	// The time in the challenge is this server's own. It can be ahead only if
	// the clock was turned back.
	now, window := uint64(s.now().UnixMilli()), uint64(s.cfg.PowWindow.Milliseconds())
	if now > issued+window || issued > now+window {
		return wire.Errorf(wire.CodePowStale, "proof of work is too old")
	}
	if !pow.VerifyRegistration(in.Pow.Challenge, in.Username, *in.Pow.Nonce, s.cfg.PowBits) {
		return wire.Errorf(wire.CodePowInvalid, "proof of work does not hold")
	}
	hash := sha256.Sum256(in.Pow.Challenge)
	fresh, err := s.store.SpendChallenge(ctx, hash[:], time.UnixMilli(int64(issued+window)))
	if err != nil {
		return err
	}
	if !fresh {
		return wire.Errorf(wire.CodePowStale, "proof of work was already used")
	}
	return nil
}

// checkNewAccount checks the signatures of a registration and that all parts
// belong together. There is no stored list yet, so the keys come from the body.
func (s *Service) checkNewAccount(q *reqauth.Request, in *wire.CreateAccount) (*db.Account, *db.NewDevice, error) {
	l, dev, m, err := account.VerifyRegistration(&account.Registration{
		Username: in.Username, Host: q.Host(), Key: in.AIK, Record: in.Record,
		List: in.List, ListSig: in.SignedList.Sig,
		Manifest: in.Manifest, ManifestSig: in.SignedManifest.Sig,
	})
	if err != nil {
		return nil, nil, verifyError(err, "registration")
	}
	if err := s.verifyAs(q, dev); err != nil {
		return nil, nil, err
	}
	if err := s.checkIssued(l); err != nil {
		return nil, nil, err
	}
	row, err := s.manifestRow(m, in.SignedManifest)
	if err != nil {
		return nil, nil, err
	}
	return &db.Account{
		UserID: dev.UserID.String(), Username: l.Username, AIK: in.AIK,
		List:       listRow(in.SignedList, l),
		IntroToken: in.IntroToken, IntroTokenVer: 1,
		ContactHash: in.ContactToken.Hash, ContactTokenVer: in.ContactToken.Ver,
	}, &db.NewDevice{
		Device:   db.Device{ID: dev.DeviceID, Record: in.Record},
		Manifest: row,
	}, nil
}

// verifyAs checks that the request itself was signed by dev and names it. The
// key came with the request. A repeat does nothing: a registration needs a fresh
// proof of work, a restore and a reset the next list version.
func (s *Service) verifyAs(q *reqauth.Request, dev *account.Device) error {
	if q.UserID != dev.UserID.String() || q.DeviceID != dev.DeviceID {
		return wire.Errorf(wire.CodeSignatureInvalid, "X-Quietly-Device names another device")
	}
	return s.auth.VerifyKey(q, dev.DSK)
}
