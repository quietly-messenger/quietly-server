package db

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// Entry makes the journal entry for a change. It is asked inside the
// transaction, when everything about the change is known. aik is the account
// key under which it was made. An error undoes the change. A nil Entry, or nothing in the result, means that there is none.
type Entry func(aik []byte) ([]byte, error)

// note stores the entry of a change, to be committed together with it. It has
// to be the last statement: then the entries of an account have the order of
// its changes, because the account row is locked.
func note(ctx context.Context, tx pgx.Tx, userID string, aik []byte, e Entry) error {
	if e == nil {
		return nil
	}
	b, err := e(aik)
	if err != nil || b == nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO journal_outbox (user_id, entry) VALUES ($1, $2)`, userID, b)
	return err
}

// Noted is an entry that is not in the journal yet.
type Noted struct {
	ID    int64
	Entry []byte
}

// JournalOutbox returns the entries that wait, in order.
func (s *Store) JournalOutbox(ctx context.Context) ([]Noted, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, entry FROM journal_outbox ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Noted])
}

// JournalWaits reports whether a change of an account is not in the journal yet.
func (s *Store) JournalWaits(ctx context.Context, userID string) (waits bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM journal_outbox WHERE user_id = $1)`, userID).Scan(&waits)
	return waits, err
}

// JournalWritten removes entries that are in the journal, which now ends at the
// given position.
func (s *Store) JournalWritten(ctx context.Context, ids []int64, position []byte) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `DELETE FROM journal_outbox WHERE id = ANY($1)`, ids); err != nil {
			return err
		}
		return putSetting(ctx, tx, settingJournal, position)
	})
}

// JournalPosition returns up to where the database has the journal, or
// ErrNotFound.
func (s *Store) JournalPosition(ctx context.Context) ([]byte, error) {
	return s.setting(ctx, settingJournal)
}

// SetJournalPosition stores the position.
func (s *Store) SetJournalPosition(ctx context.Context, position []byte) error {
	return putSetting(ctx, s.pool, settingJournal, position)
}

// ForgetJournal removes the position, so that the next start applies the whole
// journal that it finds.
func (s *Store) ForgetJournal(ctx context.Context) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM server_settings WHERE name = $1`, settingJournal)
	return err
}
