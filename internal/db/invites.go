package db

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrInviteInvalid means that an invite does not exist, has expired or is used
// up.
var ErrInviteInvalid = errors.New("invite invalid")

// Invite is what the operator sees of an invite.
type Invite struct {
	ID       string
	UsesLeft int
	Expires  time.Time
	Label    string
}

// CreateInvite stores an invite under the hash of its code.
func (s *Store) CreateInvite(ctx context.Context, i *Invite, codeHash []byte) error {
	_, err := s.pool.Exec(ctx, `
		INSERT INTO invites (id, code_hash, uses_left, expires_at, label) VALUES ($1,$2,$3,$4,$5)`,
		i.ID, codeHash, i.UsesLeft, i.Expires, i.Label)
	return err
}

// Invites returns the invites that still work, the next to expire first.
func (s *Store) Invites(ctx context.Context) ([]Invite, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id, uses_left, expires_at, label FROM invites WHERE expires_at > now() ORDER BY expires_at, id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Invite])
}

// RevokeInvite removes an invite, or returns ErrNotFound.
func (s *Store) RevokeInvite(ctx context.Context, id string) error {
	tag, err := s.pool.Exec(ctx, `DELETE FROM invites WHERE id = $1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// useInvite takes one use of an invite and deletes it with the last one. The
// row stays locked until the registration is through or rolled back.
func useInvite(ctx context.Context, tx pgx.Tx, codeHash []byte) error {
	var id string
	var left int
	err := tx.QueryRow(ctx, `
		SELECT id, uses_left FROM invites WHERE code_hash = $1 AND expires_at > now() FOR UPDATE`, codeHash).Scan(&id, &left)
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrInviteInvalid
	}
	if err != nil {
		return err
	}
	if left > 1 {
		_, err = tx.Exec(ctx, `UPDATE invites SET uses_left = uses_left - 1 WHERE id = $1`, id)
	} else {
		_, err = tx.Exec(ctx, `DELETE FROM invites WHERE id = $1`, id)
	}
	return err
}
