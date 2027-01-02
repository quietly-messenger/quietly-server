package db

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrQueueFull means that a device's queue for this kind of message is full.
// The refusal was recorded for the device's gap marker.
var ErrQueueFull = errors.New("queue full")

// Recipient is what decides whether a message for a device is let in.
type Recipient struct {
	IntroToken []byte
	// ContactHashes are the hashes of all contact tokens that are valid now.
	ContactHashes [][]byte
}

// Recipient returns the tokens for a device of the current list, or for the
// account as a whole if deviceID is 0.
func (s *Store) Recipient(ctx context.Context, userID string, deviceID uint16, now time.Time) (*Recipient, error) {
	var r Recipient
	var current []byte
	err := s.pool.QueryRow(ctx, `
		SELECT a.intro_token, a.contact_hash,
		       ARRAY(SELECT hash FROM old_contact_tokens o WHERE o.user_id = a.user_id AND o.valid_until > $3)
		FROM accounts a
		WHERE a.user_id = $1 AND ($2 = 0 OR EXISTS (
			SELECT 1 FROM account_devices d WHERE d.user_id = a.user_id AND d.device_id = $2))`, userID, deviceID, now).Scan(&r.IntroToken, &current, &r.ContactHashes)
	if err != nil {
		return nil, notFound(err)
	}
	r.ContactHashes = append(r.ContactHashes, current)
	return &r, nil
}

// Envelope is a stored message.
type Envelope struct {
	ID        string
	UserID    string
	DeviceID  uint16
	Intro     bool
	Quiet     bool
	Sealed    []byte
	ServerTS  time.Time
	NotBefore time.Time
	ExpiresAt time.Time
}

// Wake is how storing a message moves the wake state of its device.
type Wake struct {
	// At is when the device is woken unless it has the message by then.
	At time.Time
	// IntroPause is the time between two wakes for messages of strangers.
	IntroPause time.Duration
}

// IntroAccepted returns the id and time of an accepted first-contact message
// with this hash, or ErrNotFound.
func (s *Store) IntroAccepted(ctx context.Context, userID string, deviceID uint16, hash []byte, now time.Time) (id string, ts time.Time, err error) {
	return introAccepted(ctx, s.pool, userID, deviceID, hash, now)
}

func introAccepted(ctx context.Context, q querier, userID string, deviceID uint16, hash []byte, now time.Time) (id string, ts time.Time, err error) {
	err = q.QueryRow(ctx, `
		SELECT envelope_id, server_ts FROM intro_accepted
		WHERE user_id = $1 AND device_id = $2 AND sealed_hash = $3 AND expires_at > $4`,
		userID, deviceID, hash, now).Scan(&id, &ts)
	return id, ts, notFound(err)
}

// Enqueue stores e if fewer than limit messages of its kind wait for the
// device. Otherwise it counts e in the gap marker and returns ErrQueueFull. For
// a message with the intro token, hash is its SHA-256 and remember says how long
// a repeat gets the answer of the first, whether that was stored or not; e then
// takes over the id and time of that first one and stored is false.
func (s *Store) Enqueue(ctx context.Context, e *Envelope, limit int, w Wake, hash []byte, remember time.Time) (stored bool, err error) {
	full := false
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		// The lock makes counting and inserting one step.
		var locked int
		if err := tx.QueryRow(ctx, `
			SELECT 1 FROM account_devices WHERE user_id = $1 AND device_id = $2 FOR NO KEY UPDATE`,
			e.UserID, e.DeviceID).Scan(&locked); err != nil {
			return notFound(err)
		}
		if e.Intro {
			id, ts, err := introAccepted(ctx, tx, e.UserID, e.DeviceID, hash, e.ServerTS)
			if err == nil {
				e.ID, e.ServerTS = id, ts
				return nil
			}
			if !errors.Is(err, ErrNotFound) {
				return err
			}
		}
		var n, loud int
		if err := tx.QueryRow(ctx, `
			SELECT count(*), count(*) FILTER (WHERE NOT quiet) FROM envelopes
			WHERE user_id = $1 AND device_id = $2 AND intro = $3 AND expires_at > clock_timestamp()`,
			e.UserID, e.DeviceID, e.Intro).Scan(&n, &loud); err != nil {
			return err
		}
		if n >= limit {
			full = true
			_, err := tx.Exec(ctx, `
				UPDATE account_devices SET
					gap_seq = gap_seq + 1,
					gap_contact = gap_contact + CASE WHEN $3 THEN 0 ELSE 1 END,
					gap_intro = gap_intro + CASE WHEN $3 THEN 1 ELSE 0 END,
					gap_since = COALESCE(gap_since, $4),
					gap_until = $4
				WHERE user_id = $1 AND device_id = $2`, e.UserID, e.DeviceID, e.Intro, e.ServerTS)
			if err != nil || !e.Intro {
				return err
			}
			// A repeat gets the same answer as a repeat of a stored message.
			return rememberIntro(ctx, tx, e, hash, remember)
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO envelopes (id, user_id, device_id, intro, quiet, sealed, server_ts, not_before, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			e.ID, e.UserID, e.DeviceID, e.Intro, e.Quiet, e.Sealed, e.ServerTS, e.NotBefore, e.ExpiresAt); err != nil {
			return err
		}
		stored = true
		if err := planWake(ctx, tx, e, loud, w); err != nil {
			return err
		}
		if !e.Intro {
			return nil
		}
		return rememberIntro(ctx, tx, e, hash, remember)
	})
	if err != nil {
		return false, err
	}
	if full {
		return false, ErrQueueFull
	}
	return stored, nil
}

func rememberIntro(ctx context.Context, tx pgx.Tx, e *Envelope, hash []byte, until time.Time) error {
	_, err := tx.Exec(ctx, `
		INSERT INTO intro_accepted (user_id, device_id, sealed_hash, envelope_id, server_ts, expires_at)
		VALUES ($1,$2,$3,$4,$5,$6)
		ON CONFLICT (user_id, device_id, sealed_hash)
		DO UPDATE SET envelope_id = excluded.envelope_id, server_ts = excluded.server_ts, expires_at = excluded.expires_at`,
		e.UserID, e.DeviceID, hash, e.ID, e.ServerTS, until)
	return err
}

// planWake notes in the row of the device that a message wants to wake it
// (§14.3), so that a restart does not forget it. waiting is how many messages
// of this kind already wait and are not quiet.
func planWake(ctx context.Context, tx pgx.Tx, e *Envelope, waiting int, w Wake) (err error) {
	switch {
	case e.Quiet:
	case e.Intro:
		// Within the pause after the last one, at its end.
		_, err = tx.Exec(ctx, `
			UPDATE account_devices SET
				intro_wake_next = COALESCE(intro_wake_next, GREATEST($3, intro_wake_last + make_interval(secs => $4)))
			WHERE user_id = $1 AND device_id = $2`,
			e.UserID, e.DeviceID, w.At, w.IntroPause.Seconds())
	case waiting == 0:
		// Everything before this was fetched and acknowledged.
		_, err = tx.Exec(ctx, `
			UPDATE account_devices SET wake_next = $3, wake_count = 0 WHERE user_id = $1 AND device_id = $2`,
			e.UserID, e.DeviceID, w.At)
	default:
		// If the last reminder is over, a new round begins. A round takes hours,
		// so this happens less often than once an hour.
		_, err = tx.Exec(ctx, `
			UPDATE account_devices SET wake_next = $3, wake_count = 0
			WHERE user_id = $1 AND device_id = $2 AND wake_next IS NULL`, e.UserID, e.DeviceID, w.At)
	}
	return err
}

// Gap counts messages that were refused because a queue was full.
type Gap struct {
	Seq     int64
	Contact int
	Intro   int
	Since   time.Time
	Until   time.Time
}

// Queue is the result of a fetch.
type Queue struct {
	Envelopes []Envelope
	// Remaining counts the messages that wait and are not in Envelopes,
	// including those that are still held back.
	Remaining int
	Gap       *Gap
}

// Fetch returns waiting messages in order of arrival: at most limit of them,
// and no more after maxBytes of content were reached.
func (s *Store) Fetch(ctx context.Context, userID string, deviceID uint16, now time.Time, limit, maxBytes int) (*Queue, error) {
	out := &Queue{}
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			var total int
			var g Gap
			var since, until *time.Time
			if err := tx.QueryRow(ctx, `
				SELECT gap_seq, gap_contact, gap_intro, gap_since, gap_until,
				       (SELECT count(*) FROM envelopes e
				        WHERE e.user_id = d.user_id AND e.device_id = d.device_id AND e.expires_at > $3)
				FROM account_devices d WHERE user_id = $1 AND device_id = $2`, userID, deviceID, now).
				Scan(&g.Seq, &g.Contact, &g.Intro, &since, &until, &total); err != nil {
				return notFound(err)
			}
			if since != nil && until != nil {
				g.Since, g.Until = *since, *until
				out.Gap = &g
			}
			rows, err := tx.Query(ctx, `
				SELECT id, intro, quiet, sealed, server_ts, not_before, expires_at FROM (
					SELECT *, sum(octet_length(sealed)) OVER (ORDER BY seq) - octet_length(sealed) AS bytes_before
					FROM (SELECT * FROM envelopes
					      WHERE user_id = $1 AND device_id = $2 AND not_before <= $3 AND expires_at > $3
					      ORDER BY seq LIMIT $4) q) s
				WHERE bytes_before < $5 ORDER BY seq`, userID, deviceID, now, limit, maxBytes)
			if err != nil {
				return err
			}
			out.Envelopes, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (Envelope, error) {
				e := Envelope{UserID: userID, DeviceID: deviceID}
				err := r.Scan(&e.ID, &e.Intro, &e.Quiet, &e.Sealed, &e.ServerTS, &e.NotBefore, &e.ExpiresAt)
				return e, err
			})
			if err != nil {
				return err
			}
			out.Remaining = total - len(out.Envelopes)
			return nil
		})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// Envelope returns one waiting message.
func (s *Store) Envelope(ctx context.Context, userID string, deviceID uint16, id string) (*Envelope, error) {
	e := &Envelope{ID: id, UserID: userID, DeviceID: deviceID}
	err := s.pool.QueryRow(ctx, `
		SELECT intro, quiet, sealed, server_ts, not_before, expires_at FROM envelopes
		WHERE user_id = $1 AND device_id = $2 AND id = $3`, userID, deviceID, id).
		Scan(&e.Intro, &e.Quiet, &e.Sealed, &e.ServerTS, &e.NotBefore, &e.ExpiresAt)
	if err != nil {
		return nil, notFound(err)
	}
	return e, nil
}

// Ack deletes messages of a device. Ids that are not in its queue are ignored,
// whether they never existed or belong to somebody else. If gap is the current
// gap marker, it is cleared.
//
// If messages are left that want to wake the device, a new cycle of wakes
// begins at wakeAt: a device that stops in the middle of its queue would
// otherwise wait for a message to an empty queue, which cannot come. The count
// of -1 keeps messages that arrive until then from starting it earlier, since
// the device may still be at work.
func (s *Store) Ack(ctx context.Context, userID string, deviceID uint16, ids []string, gap int64, wakeAt time.Time) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		// First the device and then its messages, like everybody else.
		var locked int
		err := tx.QueryRow(ctx, `
			SELECT 1 FROM account_devices WHERE user_id = $1 AND device_id = $2 FOR NO KEY UPDATE`,
			userID, deviceID).Scan(&locked)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // removed, and its queue with it
		}
		if err != nil {
			return err
		}
		left := false
		if len(ids) > 0 {
			tag, err := tx.Exec(ctx, `
				DELETE FROM envelopes WHERE user_id = $1 AND device_id = $2 AND id = ANY($3)`,
				userID, deviceID, ids)
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				if err := tx.QueryRow(ctx, `
					SELECT EXISTS (SELECT 1 FROM envelopes WHERE user_id = $1 AND device_id = $2
						AND NOT intro AND NOT quiet AND expires_at > now())`, userID, deviceID).Scan(&left); err != nil {
					return err
				}
			}
		}
		// One statement: PostgreSQL checks the foreign key again if a transaction
		// changes a row twice, and that would lock the account after the device.
		_, err = tx.Exec(ctx, `
			UPDATE account_devices SET
				wake_count  = CASE WHEN $3 THEN -1 ELSE wake_count END,
				wake_next   = CASE WHEN $3 THEN $4 ELSE wake_next END,
				gap_contact = CASE WHEN gap_seq = $5 THEN 0 ELSE gap_contact END,
				gap_intro   = CASE WHEN gap_seq = $5 THEN 0 ELSE gap_intro END,
				gap_since   = CASE WHEN gap_seq = $5 THEN NULL ELSE gap_since END,
				gap_until   = CASE WHEN gap_seq = $5 THEN NULL ELSE gap_until END
			WHERE user_id = $1 AND device_id = $2 AND ($3 OR gap_seq = $5 AND gap_since IS NOT NULL)`,
			userID, deviceID, left, wakeAt, gap)
		return err
	})
}
