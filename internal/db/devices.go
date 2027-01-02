package db

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// AuthDevice is what request authentication needs to know about a device.
type AuthDevice struct {
	Device
	Primary bool
}

// DeviceForAuth returns a device of the current list. If there is none it
// returns ErrNotFound, and removed tells whether the id was ever given out.
func (s *Store) DeviceForAuth(ctx context.Context, userID string, deviceID uint16) (d *AuthDevice, removed bool, err error) {
	var next, primary uint16
	var id *uint16
	var record []byte
	err = s.pool.QueryRow(ctx, `
		SELECT a.next_device_id, a.primary_device_id, d.device_id, d.record
		FROM accounts a LEFT JOIN account_devices d ON d.user_id = a.user_id AND d.device_id = $2
		WHERE a.user_id = $1`, userID, deviceID).Scan(&next, &primary, &id, &record)
	if err != nil {
		return nil, false, notFound(err)
	}
	if id == nil {
		return nil, deviceID < next, ErrNotFound
	}
	return &AuthDevice{Device: Device{ID: *id, Record: record}, Primary: *id == primary}, false, nil
}

// PutManifest replaces a device's manifest. The id has to grow; a repeat of the
// stored bytes succeeds and leaves the pool as it is, because keys of it may
// have been handed out already.
func (s *Store) PutManifest(ctx context.Context, userID string, deviceID uint16, m *Manifest) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var curID *uint32
		var cur []byte
		if err := tx.QueryRow(ctx, `
			SELECT manifest_id, manifest FROM account_devices
			WHERE user_id = $1 AND device_id = $2 FOR NO KEY UPDATE`,
			userID, deviceID).Scan(&curID, &cur); err != nil {
			return notFound(err)
		}
		if curID != nil {
			if bytes.Equal(cur, m.Raw) {
				return nil
			}
			if m.ID <= *curID {
				return ErrConflict
			}
		}
		return writeManifest(ctx, tx, userID, deviceID, m)
	})
}

// Bundle is a device's manifest with at most one one-time prekey.
type Bundle struct {
	Manifest []byte
	Sig      []byte
	OneTime  *Prekey
}

// Bundle returns the bundle that everybody gets on the UTC day of now (§4.3).
// The first fetch of a day picks the key.
func (s *Store) Bundle(ctx context.Context, userID string, deviceID uint16, now time.Time) (*Bundle, error) {
	day := now.UTC().Truncate(24 * time.Hour)
	b, exhausted, err := readBundle(ctx, s.pool, userID, deviceID, day)
	if err != nil || b.OneTime != nil || exhausted {
		return b, err
	}
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		// The lock keeps the pool and the manifest together: an upload waits,
		// and so does everyone else who wants to pick today's key.
		var locked int
		if err := tx.QueryRow(ctx, `
			SELECT 1 FROM account_devices WHERE user_id = $1 AND device_id = $2 FOR NO KEY UPDATE`,
			userID, deviceID).Scan(&locked); err != nil {
			return notFound(err)
		}
		if _, err := tx.Exec(ctx, `
			UPDATE manifest_prekeys SET issued_on = $3
			WHERE user_id = $1 AND device_id = $2
			  AND NOT EXISTS (SELECT 1 FROM manifest_prekeys
			                  WHERE user_id = $1 AND device_id = $2 AND issued_on = $3)
			  AND prekey_id = (SELECT min(prekey_id) FROM manifest_prekeys
			                   WHERE user_id = $1 AND device_id = $2 AND issued_on IS NULL)`,
			userID, deviceID, day); err != nil {
			return err
		}
		// Keys of earlier days are never handed out again.
		if _, err := tx.Exec(ctx, `
			DELETE FROM manifest_prekeys WHERE user_id = $1 AND device_id = $2 AND issued_on < $3`,
			userID, deviceID, day); err != nil {
			return err
		}
		b, _, err = readBundle(ctx, tx, userID, deviceID, day)
		return err
	})
	return b, err
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// readBundle reads the bundle as it is. exhausted means that no unissued key is
// left, so that there is nothing to pick.
func readBundle(ctx context.Context, q querier, userID string, deviceID uint16, day time.Time) (b *Bundle, exhausted bool, err error) {
	b = &Bundle{}
	var id *uint32
	var key []byte
	err = q.QueryRow(ctx, `
		SELECT d.manifest, d.manifest_sig, k.prekey_id, k.key,
		       NOT EXISTS (SELECT 1 FROM manifest_prekeys p
		                   WHERE p.user_id = d.user_id AND p.device_id = d.device_id AND p.issued_on IS NULL)
		FROM account_devices d
		LEFT JOIN manifest_prekeys k
		       ON k.user_id = d.user_id AND k.device_id = d.device_id AND k.issued_on = $3
		WHERE d.user_id = $1 AND d.device_id = $2`,
		userID, deviceID, day).Scan(&b.Manifest, &b.Sig, &id, &key, &exhausted)
	if err != nil {
		return nil, false, notFound(err)
	}
	if b.Manifest == nil {
		return nil, false, ErrNoManifest
	}
	if id != nil {
		b.OneTime = &Prekey{ID: *id, Key: key}
	}
	return b, exhausted, nil
}

// RaiseStartCounter stores the highest start counter of a device and returns
// the value from before (§14.2).
func (s *Store) RaiseStartCounter(ctx context.Context, userID string, deviceID uint16, counter uint64) (before uint64, err error) {
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `
			SELECT start_counter FROM account_devices
			WHERE user_id = $1 AND device_id = $2 FOR NO KEY UPDATE`, userID, deviceID).Scan(&before); err != nil {
			return notFound(err)
		}
		if counter <= before {
			return nil
		}
		_, err := tx.Exec(ctx, `
			UPDATE account_devices SET start_counter = $3 WHERE user_id = $1 AND device_id = $2`,
			userID, deviceID, counter)
		return err
	})
	return before, err
}

// IsMissing reports whether err says that the row is not there.
func IsMissing(err error) bool { return errors.Is(err, ErrNotFound) }
