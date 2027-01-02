package db

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Errors of the attachment store.
var (
	// ErrQuota means that the recipient's quota is used up.
	ErrQuota = errors.New("quota used up")
	// ErrIncomplete means that parts are missing.
	ErrIncomplete = errors.New("parts are missing")
)

// Attachment is an object's row.
type Attachment struct {
	IDHash    []byte
	UserID    string
	Size      int64
	WriteHash []byte
	Complete  bool
}

// alive is the condition under which an object exists for its users.
const alive = `(CASE WHEN complete THEN expires_at ELSE upload_until END) > `

// CreateAttachment stores a new object if its recipient has fewer than
// maxOpen unfinished ones and maxLive allows for its size. An upload that has no
// part yet and ends before emptyUntil does not count any more.
func (s *Store) CreateAttachment(ctx context.Context, a *Attachment, now, uploadUntil, emptyUntil, expires time.Time, maxOpen int, maxLive int64) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		// Uploads for one recipient are admitted one after the other.
		var id string
		if err := tx.QueryRow(ctx, `SELECT user_id::text FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE`,
			a.UserID).Scan(&id); err != nil {
			return notFound(err)
		}
		var open int
		var live int64
		if err := tx.QueryRow(ctx, `
			SELECT count(*) FILTER (WHERE NOT complete AND (stored > 0 OR upload_until >= $3)), COALESCE(sum(stored), 0)
			FROM attachments WHERE user_id = $1 AND `+alive+`$2`, a.UserID, now, emptyUntil).Scan(&open, &live); err != nil {
			return err
		}
		if open >= maxOpen || live+a.Size > maxLive {
			return ErrQuota
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO attachments (id_hash, user_id, size, write_hash, upload_until, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6)`, a.IDHash, a.UserID, a.Size, a.WriteHash, uploadUntil, expires)
		return err
	})
}

const attachmentColumns = `id_hash, user_id::text, size, write_hash, complete`

func scanAttachment(row pgx.Row) (*Attachment, error) {
	var a Attachment
	err := row.Scan(&a.IDHash, &a.UserID, &a.Size, &a.WriteHash, &a.Complete)
	if err != nil {
		return nil, notFound(err)
	}
	return &a, nil
}

// Attachment returns an object that exists now.
func (s *Store) Attachment(ctx context.Context, idHash []byte, now time.Time) (*Attachment, error) {
	return scanAttachment(s.pool.QueryRow(ctx, `
		SELECT `+attachmentColumns+` FROM attachments WHERE id_hash = $1 AND `+alive+`$2`, idHash, now))
}

// AttachmentParts returns the numbers of the parts that are there, in order.
func (s *Store) AttachmentParts(ctx context.Context, idHash []byte) ([]int, error) {
	rows, err := s.pool.Query(ctx, `SELECT part FROM attachment_parts WHERE id_hash = $1 ORDER BY part`, idHash)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int])
}

// StorePart records a part of n bytes. place moves the finished file to where
// it belongs; it runs under a lock on the object, so that a part never changes
// an object that is complete. It returns how many bytes are stored in addition.
func (s *Store) StorePart(ctx context.Context, idHash []byte, part int, n, maxLive int64, now time.Time, place func() error) (added int64, err error) {
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		// Parts for one recipient are counted one after the other. This lock has
		// nothing to do with the rows, so nobody can wait for it in a circle.
		if _, err := tx.Exec(ctx, `
			SELECT pg_advisory_xact_lock(hashtextextended('attachments ' || user_id::text, 0))
			FROM attachments WHERE id_hash = $1`, idHash); err != nil {
			return err
		}
		a, err := scanAttachment(tx.QueryRow(ctx, `
			SELECT `+attachmentColumns+` FROM attachments
			WHERE id_hash = $1 AND `+alive+`$2 FOR UPDATE`, idHash, now))
		if err != nil {
			return err
		}
		if a.Complete {
			return ErrConflict
		}
		tag, err := tx.Exec(ctx, `
			INSERT INTO attachment_parts (id_hash, part) VALUES ($1, $2) ON CONFLICT DO NOTHING`, idHash, part)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 1 {
			var live int64
			if err := tx.QueryRow(ctx, `
				SELECT COALESCE(sum(stored), 0) FROM attachments WHERE user_id = $1 AND `+alive+`$2`,
				a.UserID, now).Scan(&live); err != nil {
				return err
			}
			if live+n > maxLive {
				return ErrQuota
			}
			if _, err := tx.Exec(ctx, `UPDATE attachments SET stored = stored + $2 WHERE id_hash = $1`, idHash, n); err != nil {
				return err
			}
			added = n
		}
		return place()
	})
	if err != nil {
		return 0, err
	}
	return added, nil
}

// CompleteAttachment closes an object whose parts are all there. Repeating it
// succeeds.
func (s *Store) CompleteAttachment(ctx context.Context, idHash []byte, parts int, now time.Time) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		a, err := scanAttachment(tx.QueryRow(ctx, `
			SELECT `+attachmentColumns+` FROM attachments
			WHERE id_hash = $1 AND `+alive+`$2 FOR UPDATE`, idHash, now))
		if err != nil || a.Complete {
			return err
		}
		var have int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM attachment_parts WHERE id_hash = $1`, idHash).Scan(&have); err != nil {
			return err
		}
		if have != parts {
			return ErrIncomplete
		}
		_, err = tx.Exec(ctx, `UPDATE attachments SET complete = true WHERE id_hash = $1`, idHash)
		return err
	})
}

// DeadAttachments returns objects that have expired or were given up, in the
// order of their hashes and after the one given.
func (s *Store) DeadAttachments(ctx context.Context, now time.Time, after []byte, limit int) ([][]byte, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT id_hash FROM attachments
		WHERE (expires_at <= $1 OR (NOT complete AND upload_until <= $1)) AND id_hash > COALESCE($3, ''::bytea)
		ORDER BY id_hash LIMIT $2`, now, limit, after)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[[]byte])
}

// RemoveAttachment deletes an object: its files with remove, then its row. If
// it fails in between, the row stays and the object is tried again.
func (s *Store) RemoveAttachment(ctx context.Context, idHash []byte, remove func() error) (freed int64, err error) {
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT stored FROM attachments WHERE id_hash = $1 FOR UPDATE`, idHash).Scan(&freed)
		if err != nil {
			return notFound(err)
		}
		if err := remove(); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM attachments WHERE id_hash = $1`, idHash)
		return err
	})
	if err != nil {
		return 0, err
	}
	return freed, nil
}

// AttachmentBytes returns how many bytes all objects occupy.
func (s *Store) AttachmentBytes(ctx context.Context) (n int64, err error) {
	err = s.pool.QueryRow(ctx, `SELECT COALESCE(sum(stored), 0)::bigint FROM attachments`).Scan(&n)
	return n, err
}

// UnknownAttachments returns those of the hashes that have no row.
func (s *Store) UnknownAttachments(ctx context.Context, hashes [][]byte) ([][]byte, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT h FROM unnest($1::bytea[]) h WHERE NOT EXISTS (SELECT 1 FROM attachments WHERE id_hash = h)`, hashes)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[[]byte])
}
