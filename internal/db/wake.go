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
	// Count is how many wakes were sent for the messages that wait, or -1 after
	// some of them were acknowledged and not all.
	Count     int // wakes sent for the contact messages that wait now
	Next      *time.Time
	IntroNext *time.Time
	IntroLast *time.Time
	Pending   bool  // the last wake is not confirmed
	Seq       int64 // number of the last wake

	// Read only: what waits that is not quiet.
	Contact Waiting
	Intro   Waiting
}

// Waiting says whether messages of one kind wait for a device.
type Waiting struct {
	Now bool
	// Held is when the first message that is still held back becomes visible.
	Held *time.Time
}

// UpdateWake changes the wake state of a device with fn, under a lock. clock is
// read once the lock is there: everything stored before then counts.
func (s *Store) UpdateWake(ctx context.Context, k DeviceKey, clock func() time.Time, fn func(*WakeState, time.Time)) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var w WakeState
		if err := tx.QueryRow(ctx, `
			SELECT wake_count, wake_next, intro_wake_next, intro_wake_last, wake_pending, wake_seq
			FROM account_devices WHERE user_id = $1 AND device_id = $2 FOR NO KEY UPDATE`, k.UserID, k.DeviceID).
			Scan(&w.Count, &w.Next, &w.IntroNext, &w.IntroLast, &w.Pending, &w.Seq); err != nil {
			return notFound(err)
		}
		now := clock()
		// A statement of its own, so that it sees everything up to the lock.
		rows, err := tx.Query(ctx, `
			SELECT intro, bool_or(not_before <= $3), min(not_before) FILTER (WHERE not_before > $3) FROM envelopes
			WHERE user_id = $1 AND device_id = $2 AND NOT quiet AND expires_at > $3 GROUP BY intro`, k.UserID, k.DeviceID, now)
		if err != nil {
			return err
		}
		var intro bool
		var v Waiting
		if _, err := pgx.ForEachRow(rows, []any{&intro, &v.Now, &v.Held}, func() error {
			if intro {
				w.Intro = v
			} else {
				w.Contact = v
			}
			v = Waiting{}
			return nil
		}); err != nil {
			return err
		}
		fn(&w, now)
		_, err = tx.Exec(ctx, `
			UPDATE account_devices SET
				wake_count = $3, wake_next = $4, intro_wake_next = $5, intro_wake_last = $6, wake_pending = $7, wake_seq = $8
			WHERE user_id = $1 AND device_id = $2`,
			k.UserID, k.DeviceID, w.Count, w.Next, w.IntroNext, w.IntroLast, w.Pending, w.Seq)
		return err
	})
}

const loud = `EXISTS (SELECT 1 FROM envelopes e WHERE e.user_id = $1 AND e.device_id = $2
	AND NOT e.quiet AND e.not_before <= $3 AND e.expires_at > $3)`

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
// reason for it, and the number of that wake.
func (s *Store) WakePending(ctx context.Context, k DeviceKey, now time.Time) (pending bool, seq int64, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT wake_pending AND `+loud+`, wake_seq
		FROM account_devices WHERE user_id = $1 AND device_id = $2`, k.UserID, k.DeviceID, now).Scan(&pending, &seq)
	return pending, seq, notFound(err)
}

// StartRound plans a wake for a device whose reminders are used up and that
// still has contact messages waiting. It reports whether it did.
func (s *Store) StartRound(ctx context.Context, k DeviceKey, now time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `
		UPDATE account_devices SET wake_next = $3, wake_count = 0
		WHERE user_id = $1 AND device_id = $2 AND wake_next IS NULL AND EXISTS (
			SELECT 1 FROM envelopes e WHERE e.user_id = $1 AND e.device_id = $2
			AND NOT e.intro AND NOT e.quiet AND e.not_before <= $3 AND e.expires_at > $3)`, k.UserID, k.DeviceID, now)
	return tag.RowsAffected() == 1, err
}

// PendingPushes returns the devices with a push endpoint that have an
// unconfirmed wake and still a reason for it. With forgotten, it leaves out
// those for which another wake is planned.
func (s *Store) PendingPushes(ctx context.Context, now time.Time, forgotten bool) ([]DeviceKey, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT user_id::text, device_id FROM account_devices d
		WHERE wake_pending AND push_active AND NOT ($2 AND (wake_next IS NOT NULL OR intro_wake_next IS NOT NULL)) AND EXISTS (
			SELECT 1 FROM envelopes e WHERE e.user_id = d.user_id AND e.device_id = d.device_id
			AND NOT e.quiet AND e.not_before <= $1 AND e.expires_at > $1)`, now, forgotten)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[DeviceKey])
}

// WakeAgain plans another wake at the given time for a device whose last one
// was not confirmed, for each kind of message that waits and has none planned.
func (s *Store) WakeAgain(ctx context.Context, k DeviceKey, now, at time.Time) error {
	const waits = `EXISTS (SELECT 1 FROM envelopes e WHERE e.user_id = $1 AND e.device_id = $2
		AND NOT e.quiet AND e.expires_at > $3 AND `
	_, err := s.pool.Exec(ctx, `
		UPDATE account_devices SET
			wake_next = CASE WHEN wake_next IS NULL AND `+waits+`NOT e.intro) THEN $4 ELSE wake_next END,
			intro_wake_next = CASE WHEN intro_wake_next IS NULL AND `+waits+`e.intro) THEN $4 ELSE intro_wake_next END
		WHERE user_id = $1 AND device_id = $2 AND wake_pending`, k.UserID, k.DeviceID, now, at)
	return err
}

// WakeConfirmed notes that the wake with this number arrived. It says nothing
// about later ones.
func (s *Store) WakeConfirmed(ctx context.Context, k DeviceKey, seq int64) error {
	_, err := s.pool.Exec(ctx, `
		UPDATE account_devices SET wake_pending = false WHERE user_id = $1 AND device_id = $2 AND wake_seq = $3 AND wake_pending`,
		k.UserID, k.DeviceID, seq)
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
	WakeSeq   int64 // number of the last wake
}

// PushSubscription returns a device's subscription, or ErrNotFound.
func (s *Store) PushSubscription(ctx context.Context, k DeviceKey) (*Push, error) {
	var p Push
	err := s.pool.QueryRow(ctx, `
		SELECT push_endpoint, push_p256dh, push_auth, push_challenge, push_active, wake_seq FROM account_devices
		WHERE user_id = $1 AND device_id = $2 AND push_endpoint IS NOT NULL`, k.UserID, k.DeviceID).
		Scan(&p.Endpoint, &p.P256DH, &p.Auth, &p.Challenge, &p.Active, &p.WakeSeq)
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

// DeviceState returns the id of a device's manifest, or 0 if it has none, and
// whether it has a push subscription in use.
func (s *Store) DeviceState(ctx context.Context, k DeviceKey) (manifestID uint32, push bool, err error) {
	err = s.pool.QueryRow(ctx, `
		SELECT COALESCE(manifest_id, 0), push_active FROM account_devices WHERE user_id = $1 AND device_id = $2`,
		k.UserID, k.DeviceID).Scan(&manifestID, &push)
	return manifestID, push, notFound(err)
}
