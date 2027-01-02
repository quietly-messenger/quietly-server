// Package db is the PostgreSQL store of protocol v2. There is one
// implementation and the tests run against a real server: the rules that matter
// here are about concurrent writes, which a stand-in would not reproduce.
package db

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Errors that callers translate into protocol errors.
var (
	ErrNotFound      = errors.New("not found")
	ErrConflict      = errors.New("stored state changed")
	ErrUsernameTaken = errors.New("username taken")
	ErrIDReserved    = errors.New("user id in use or reserved")
)

// Store is safe for concurrent use.
type Store struct {
	pool *pgxpool.Pool
}

// New wraps a connection pool.
func New(pool *pgxpool.Pool) *Store { return &Store{pool: pool} }

// inTx runs fn in a READ COMMITTED transaction. Every writer that depends on
// what it read takes a row lock first, in the order account, then device.
func (s *Store) inTx(ctx context.Context, fn func(pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, s.pool, fn)
}

// IsBadValue reports whether the database refused what was to be stored: a value
// out of range, or one that breaks a constraint.
func IsBadValue(err error) bool {
	var e *pgconn.PgError
	return errors.As(err, &e) && (strings.HasPrefix(e.Code, "22") || strings.HasPrefix(e.Code, "23"))
}

// violated reports whether err is a unique violation of the named constraint.
func violated(err error, constraint string) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505" && pg.ConstraintName == constraint
}

// Expected reports whether err is an answer of this package, after which
// nothing was changed. After any other error a transaction may have taken
// effect.
func Expected(err error) bool {
	for _, e := range []error{ErrNotFound, ErrConflict, ErrQuota, ErrIncomplete} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// notFound turns pgx's "no rows" into ErrNotFound.
func notFound(err error) error {
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

// Setting names in server_settings.
const (
	settingMode      = "registration_mode"
	settingPowSecret = "pow_secret"
	settingPushKey   = "push_key"
	settingJournal   = "journal_position"
)

func (s *Store) setting(ctx context.Context, name string) ([]byte, error) {
	var v []byte
	err := s.pool.QueryRow(ctx, `SELECT value FROM server_settings WHERE name = $1`, name).Scan(&v)
	return v, notFound(err)
}

// execer is a pool or a transaction.
type execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

func putSetting(ctx context.Context, to execer, name string, value []byte) error {
	_, err := to.Exec(ctx, `
		INSERT INTO server_settings (name, value) VALUES ($1, $2)
		ON CONFLICT (name) DO UPDATE SET value = excluded.value`, name, value)
	return err
}

// settingOnce stores value under name unless the name is taken, and returns
// whatever is stored afterwards. Two servers starting at once agree on it.
func (s *Store) settingOnce(ctx context.Context, name string, value []byte) ([]byte, error) {
	if _, err := s.pool.Exec(ctx, `
		INSERT INTO server_settings (name, value) VALUES ($1, $2)
		ON CONFLICT (name) DO NOTHING`, name, value); err != nil {
		return nil, err
	}
	return s.setting(ctx, name)
}

// RegistrationMode returns the stored mode, or "" when none was ever set.
func (s *Store) RegistrationMode(ctx context.Context) (string, error) {
	v, err := s.setting(ctx, settingMode)
	if errors.Is(err, ErrNotFound) {
		return "", nil
	}
	return string(v), err
}

// SetRegistrationMode stores the mode. Running servers see it with their next
// request.
func (s *Store) SetRegistrationMode(ctx context.Context, mode string) error {
	return putSetting(ctx, s.pool, settingMode, []byte(mode))
}

// PowSecret returns the secret behind proof-of-work challenges, storing
// candidate as the secret if there is none yet.
func (s *Store) PowSecret(ctx context.Context, candidate []byte) ([]byte, error) {
	return s.settingOnce(ctx, settingPowSecret, candidate)
}

// PushKey returns the key that identifies this server to push providers,
// storing candidate as the key if there is none yet.
func (s *Store) PushKey(ctx context.Context, candidate []byte) ([]byte, error) {
	return s.settingOnce(ctx, settingPushKey, candidate)
}

// SpendChallenge records a challenge as used and reports whether it was fresh.
// It commits by itself, so the proof stays spent whatever happens next (§13.4).
func (s *Store) SpendChallenge(ctx context.Context, hash []byte, expires time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		INSERT INTO spent_challenges (challenge_hash, expires_at) VALUES ($1, $2)
		ON CONFLICT (challenge_hash) DO NOTHING`, hash, expires)
	return tag.RowsAffected() == 1, err
}

// Cleanup deletes rows that have no further effect.
func (s *Store) Cleanup(ctx context.Context, now time.Time) error {
	for _, q := range []string{
		`DELETE FROM spent_challenges WHERE expires_at < $1`,
		`DELETE FROM envelopes WHERE expires_at < $1`,
		`DELETE FROM intro_accepted WHERE expires_at < $1`,
		`DELETE FROM old_contact_tokens WHERE valid_until < $1`,
		`DELETE FROM invites WHERE expires_at < $1`,
		`DELETE FROM username_reservations WHERE until < $1`,
	} {
		if _, err := s.pool.Exec(ctx, q, now); err != nil {
			return fmt.Errorf("cleanup: %w", err)
		}
	}
	return nil
}
