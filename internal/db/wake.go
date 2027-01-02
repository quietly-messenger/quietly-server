package db

import (
	"context"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// DeviceKey names a device.
type DeviceKey struct {
	UserID   string
	DeviceID uint16
}

// WakeState is what decides when a device is woken next.
type WakeState struct {
	Count     int // wakes sent for the contact messages that wait now
	Next      *time.Time
	IntroNext *time.Time
	IntroLast *time.Time
	Pending   bool // the last wake is not confirmed

	// Read only: whether messages wait that are not quiet.
	ContactWaiting bool
	IntroWaiting   bool
}

const loud = `EXISTS (SELECT 1 FROM envelopes e WHERE e.user_id = $1 AND e.device_id = $2
	AND NOT e.quiet AND e.not_before <= $3 AND e.expires_at > $3 AND e.intro = `

// UpdateWake changes the wake state of a device with fn, under a lock.
func (s *Store) UpdateWake(ctx context.Context, k DeviceKey, now time.Time, fn func(*WakeState)) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var w WakeState
		if err := tx.QueryRow(ctx, `
			SELECT wake_count, wake_next, intro_wake_next, intro_wake_last, wake_pending
			FROM account_devices WHERE user_id = $1 AND device_id = $2 FOR NO KEY UPDATE`, k.UserID, k.DeviceID).
			Scan(&w.Count, &w.Next, &w.IntroNext, &w.IntroLast, &w.Pending); err != nil {
			return notFound(err)
		}
		// A statement of its own, so that it sees everything up to the lock.
		if err := tx.QueryRow(ctx, `SELECT `+loud+`false), `+loud+`true)`, k.UserID, k.DeviceID, now).
			Scan(&w.ContactWaiting, &w.IntroWaiting); err != nil {
			return err
		}
		fn(&w)
		_, err := tx.Exec(ctx, `
			UPDATE account_devices SET
				wake_count = $3, wake_next = $4, intro_wake_next = $5, intro_wake_last = $6, wake_pending = $7
			WHERE user_id = $1 AND device_id = $2`,
			k.UserID, k.DeviceID, w.Count, w.Next, w.IntroNext, w.IntroLast, w.Pending)
		return err
	})
}

// DueWakes returns devices for which something is due.
func (s *Store) DueWakes(ctx context.Context, now time.Time, limit int) ([]DeviceKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT user_id::text, device_id FROM account_devices
		WHERE (wake_next IS NOT NULL OR intro_wake_next IS NOT NULL) AND LEAST(wake_next, intro_wake_next) <= $1
		ORDER BY LEAST(wake_next, intro_wake_next) LIMIT $2`, now, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DeviceKey])
}

// WakePending reports whether a device has an unconfirmed wake and still has a
// reason for it.
func (s *Store) WakePending(ctx context.Context, k DeviceKey, now time.Time) (pending bool, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT wake_pending AND (`+loud+`false) OR `+loud+`true))
		FROM account_devices WHERE user_id = $1 AND device_id = $2`, k.UserID, k.DeviceID, now).Scan(&pending)
	return pending, notFound(err)
}

// WakeConfirmed notes that the last wake arrived.
func (s *Store) WakeConfirmed(ctx context.Context, k DeviceKey) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE account_devices SET wake_pending = false WHERE user_id = $1 AND device_id = $2 AND wake_pending`,
		k.UserID, k.DeviceID)
	return err
}

// PutWakeHash stores the hash of a device's wake token, or none. changed tells
// whether it is another one than before.
func (s *Store) PutWakeHash(ctx context.Context, k DeviceKey, hash []byte) (changed bool, err error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE account_devices SET wake_hash = $3
		WHERE user_id = $1 AND device_id = $2 AND wake_hash IS DISTINCT FROM $3`, k.UserID, k.DeviceID, hash)
	if violated(err, "account_devices_wake_hash_key") {
		return false, ErrConflict
	}
	return tag.RowsAffected() == 1, err
}

// DeviceByWakeHash finds the device that registered a wake token.
func (s *Store) DeviceByWakeHash(ctx context.Context, hash []byte) (k DeviceKey, err error) {
	err = s.pool.QueryRow(ctx, `SELECT user_id::text, device_id FROM account_devices WHERE wake_hash = $1`, hash).
		Scan(&k.UserID, &k.DeviceID)
	return k, notFound(err)
}

// Push is a Web Push subscription.
type Push struct {
	Endpoint  string
	P256DH    []byte
	Auth      []byte
	Challenge []byte // hash of the activation value, while inactive
	Active    bool
}

// PushSubscription returns a device's subscription, or ErrNotFound.
func (s *Store) PushSubscription(ctx context.Context, k DeviceKey) (*Push, error) {
	var p Push
	err := s.pool.QueryRow(ctx, `
		SELECT push_endpoint, push_p256dh, push_auth, push_challenge, push_active FROM account_devices
		WHERE user_id = $1 AND device_id = $2 AND push_endpoint IS NOT NULL`, k.UserID, k.DeviceID).
		Scan(&p.Endpoint, &p.P256DH, &p.Auth, &p.Challenge, &p.Active)
	if err != nil {
		return nil, notFound(err)
	}
	return &p, nil
}

// PutPush stores a subscription that waits for its activation, or removes the
// stored one if p is nil.
func (s *Store) PutPush(ctx context.Context, k DeviceKey, p *Push) error {
	if p == nil {
		p = &Push{}
	}
	tag, err := s.pool.Exec(ctx, `
		UPDATE account_devices SET push_endpoint = NULLIF($3, ''), push_p256dh = $4, push_auth = $5,
			push_challenge = $6, push_active = false, push_failures = 0
		WHERE user_id = $1 AND device_id = $2`, k.UserID, k.DeviceID, p.Endpoint, p.P256DH, p.Auth, p.Challenge)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ActivatePush activates the subscription if endpoint and challenge are the
// stored ones.
func (s *Store) ActivatePush(ctx context.Context, k DeviceKey, endpoint string, challenge []byte) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE account_devices SET push_active = true, push_challenge = NULL
		WHERE user_id = $1 AND device_id = $2 AND push_endpoint = $3 AND push_challenge = $4`,
		k.UserID, k.DeviceID, endpoint, challenge)
	return tag.RowsAffected() == 1, err
}

// PushResult counts failures in a row of an endpoint. At drop it is removed.
func (s *Store) PushResult(ctx context.Context, k DeviceKey, endpoint string, ok bool, drop int) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE account_devices SET
			push_failures = CASE WHEN $4 THEN 0 ELSE push_failures + 1 END,
			push_active = push_active AND ($4 OR push_failures + 1 < $5),
			push_endpoint = CASE WHEN $4 OR push_failures + 1 < $5 THEN push_endpoint END
		WHERE user_id = $1 AND device_id = $2 AND push_endpoint = $3 AND NOT ($4 AND push_failures = 0)`,
		k.UserID, k.DeviceID, endpoint, ok, drop)
	return err
}

func (k DeviceKey) String() string { return k.UserID + "." + strconv.Itoa(int(k.DeviceID)) }

// PushActive reports whether a device has a subscription in use.
func (s *Store) PushActive(ctx context.Context, k DeviceKey) (active bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT push_active FROM account_devices WHERE user_id = $1 AND device_id = $2`,
		k.UserID, k.DeviceID).Scan(&active)
	return active, notFound(err)
}
