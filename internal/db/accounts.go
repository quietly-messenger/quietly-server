package db

import (
	"bytes"
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Manifest is a signed prekey manifest and the one-time prekeys it covers.
type Manifest struct {
	ID      uint32
	Raw     []byte
	Sig     []byte
	OneTime []Prekey
}

// Prekey is a one-time prekey pair.
type Prekey struct {
	ID  uint32
	Key []byte
}

// List is a signed device list with the values later changes depend on.
type List struct {
	Raw          []byte
	Sig          []byte
	Version      uint32
	NextDeviceID uint16
	Primary      uint16
}

// Account is an account row.
type Account struct {
	UserID          string
	Username        string
	AIK             []byte
	List            List
	IntroToken      []byte
	IntroTokenVer   uint32
	ContactHash     []byte
	ContactTokenVer uint32
}

// Device is a device row without its manifest.
type Device struct {
	ID     uint16
	Record []byte
}

// NewDevice is a device to be added. Manifest is nil for a linked device,
// which uploads its first one itself.
type NewDevice struct {
	Device
	Manifest *Manifest
}

// Reset is one link of the chain of account keys: the signed statement and the
// signature of the old key (§3.6).
type Reset struct {
	Statement []byte
	Sig       []byte
}

const accountColumns = `user_id::text, username, aik, list, list_sig, list_version,
	next_device_id, primary_device_id, intro_token, intro_token_ver, contact_hash, contact_token_ver`

func scanAccount(row pgx.Row) (*Account, error) {
	var a Account
	err := row.Scan(&a.UserID, &a.Username, &a.AIK, &a.List.Raw, &a.List.Sig, &a.List.Version,
		&a.List.NextDeviceID, &a.List.Primary, &a.IntroToken, &a.IntroTokenVer, &a.ContactHash, &a.ContactTokenVer)
	if err != nil {
		return nil, notFound(err)
	}
	return &a, nil
}

// CreateAccount stores an account with its first device. It returns
// ErrInviteInvalid, ErrUsernameTaken or ErrIDReserved without side effects.
// inviteHash is the hash of the invite that pays for the account, or nil if
// none is needed.
func (s *Store) CreateAccount(ctx context.Context, a *Account, d *NewDevice, inviteHash []byte, entry Entry) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if inviteHash != nil {
			if err := useInvite(ctx, tx, inviteHash); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `
			INSERT INTO accounts (user_id, username, aik, list, list_sig, list_version,
				next_device_id, primary_device_id, intro_token, intro_token_ver, contact_hash, contact_token_ver)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`,
			a.UserID, a.Username, a.AIK, a.List.Raw, a.List.Sig, a.List.Version,
			a.List.NextDeviceID, a.List.Primary, a.IntroToken, a.IntroTokenVer, a.ContactHash, a.ContactTokenVer)
		switch {
		case violated(err, "accounts_username_key"):
			return ErrUsernameTaken
		case violated(err, "accounts_pkey"):
			return ErrIDReserved
		case err != nil:
			return err
		}
		// Only now: the insert waits for a concurrent deletion of an account
		// with the same name or id, and this statement then sees what that
		// deletion reserved.
		var held, reserved bool
		if err := tx.QueryRow(ctx, `
			SELECT EXISTS (SELECT 1 FROM username_reservations WHERE username = $1 AND until > now()),
			       EXISTS (SELECT 1 FROM deleted_accounts WHERE user_id = $2)`,
			a.Username, a.UserID).Scan(&held, &reserved); err != nil {
			return err
		}
		if reserved {
			return ErrIDReserved
		}
		if held {
			return ErrUsernameTaken
		}
		if err := insertDevice(ctx, tx, a.UserID, d); err != nil {
			return err
		}
		return note(ctx, tx, a.UserID, a.AIK, entry)
	})
}

func insertDevice(ctx context.Context, tx pgx.Tx, userID string, d *NewDevice) error {
	if _, err := tx.Exec(ctx, `
		INSERT INTO account_devices (user_id, device_id, record) VALUES ($1,$2,$3)`,
		userID, d.ID, d.Record); err != nil {
		return err
	}
	if d.Manifest == nil {
		return nil
	}
	return writeManifest(ctx, tx, userID, d.ID, d.Manifest)
}

// writeManifest replaces a device's manifest and its whole pool (§4.2). The
// device row must be locked or new.
func writeManifest(ctx context.Context, tx pgx.Tx, userID string, deviceID uint16, m *Manifest) error {
	if _, err := tx.Exec(ctx, `
		UPDATE account_devices SET manifest_id = $3, manifest = $4, manifest_sig = $5
		WHERE user_id = $1 AND device_id = $2`, userID, deviceID, m.ID, m.Raw, m.Sig); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `
		DELETE FROM manifest_prekeys WHERE user_id = $1 AND device_id = $2`, userID, deviceID); err != nil {
		return err
	}
	rows := make([][]any, len(m.OneTime))
	for i, k := range m.OneTime {
		rows[i] = []any{userID, int32(deviceID), int64(k.ID), k.Key}
	}
	_, err := tx.CopyFrom(ctx, pgx.Identifier{"manifest_prekeys"},
		[]string{"user_id", "device_id", "prekey_id", "key"}, pgx.CopyFromRows(rows))
	return err
}

// Account returns an account by id.
func (s *Store) Account(ctx context.Context, userID string) (*Account, error) {
	return scanAccount(s.pool.QueryRow(ctx, `SELECT `+accountColumns+` FROM accounts WHERE user_id = $1`, userID))
}

// Identity is everything that the identity lookups return.
type Identity struct {
	Account
	Devices []Device
	Resets  []Reset
}

// IdentityByID returns an identity by account id.
func (s *Store) IdentityByID(ctx context.Context, userID string) (*Identity, error) {
	return s.identity(ctx, `user_id = $1`, userID, true)
}

// AccountWithDevices is IdentityByID without the history of account keys, which
// can be long.
func (s *Store) AccountWithDevices(ctx context.Context, userID string) (*Identity, error) {
	return s.identity(ctx, `user_id = $1`, userID, false)
}

// ResetHistory returns the history of account keys, oldest first.
func (s *Store) ResetHistory(ctx context.Context, userID string) ([]Reset, error) {
	return resets(ctx, s.pool, userID)
}

// IdentityByUsername returns an identity by username.
func (s *Store) IdentityByUsername(ctx context.Context, username string) (*Identity, error) {
	return s.identity(ctx, `username = $1`, username, true)
}

// identity reads the account, its devices and its resets from one snapshot, so
// that the records always match the list.
func (s *Store) identity(ctx context.Context, where, arg string, withResets bool) (*Identity, error) {
	var out Identity
	err := pgx.BeginTxFunc(ctx, s.pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly},
		func(tx pgx.Tx) error {
			a, err := scanAccount(tx.QueryRow(ctx, `SELECT `+accountColumns+` FROM accounts WHERE `+where, arg))
			if err != nil {
				return err
			}
			out.Account = *a
			rows, err := tx.Query(ctx, `
				SELECT device_id, record FROM account_devices
				WHERE user_id = $1 ORDER BY device_id`, a.UserID)
			if err != nil {
				return err
			}
			out.Devices, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (d Device, err error) {
				err = r.Scan(&d.ID, &d.Record)
				return d, err
			})
			if err != nil {
				return err
			}
			if withResets {
				out.Resets, err = resets(ctx, tx, a.UserID)
			}
			return err
		})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// ListChange replaces an account's device list. It was checked against the
// stored list ExpectVersion under the account key ExpectAIK, and applies only
// if both are still current.
type ListChange struct {
	UserID        string
	ExpectAIK     []byte
	ExpectVersion uint32
	List          List
	Add           []NewDevice
	// Remove names the devices that leave the list. Their prekeys, queues and
	// tokens go with them in the same transaction (§3.3).
	Remove []uint16
	// NewIdentity is set if the account key changes (§3.6, §14.2).
	NewIdentity *NewIdentity
	// Entry is for the journal.
	Entry Entry
}

// NewIdentity replaces the account key and both delivery tokens.
type NewIdentity struct {
	AIK         []byte
	Resets      []Reset // from the stored key to AIK
	IntroToken  []byte
	ContactHash []byte

	// If these are 0, ApplyList sets them to versions after the stored ones.
	IntroTokenVer   uint32
	ContactTokenVer uint32
}

// ApplyList applies a list change, or returns ErrConflict or ErrNotFound.
func (s *Store) ApplyList(ctx context.Context, c *ListChange) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		if err := applyList(ctx, tx, c); err != nil {
			return err
		}
		return note(ctx, tx, c.UserID, c.ExpectAIK, c.Entry)
	})
}

func applyList(ctx context.Context, tx pgx.Tx, c *ListChange) error {
	var aik []byte
	var version uint32
	err := tx.QueryRow(ctx, `SELECT aik, list_version FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE`,
		c.UserID).Scan(&aik, &version)
	if err != nil {
		return notFound(err)
	}
	if version != c.ExpectVersion || !bytes.Equal(aik, c.ExpectAIK) {
		return ErrConflict
	}
	if _, err := tx.Exec(ctx, `
		UPDATE accounts SET list = $2, list_sig = $3, list_version = $4, next_device_id = $5, primary_device_id = $6
		WHERE user_id = $1`,
		c.UserID, c.List.Raw, c.List.Sig, c.List.Version, c.List.NextDeviceID, c.List.Primary); err != nil {
		return err
	}
	for _, id := range c.Remove {
		if _, err := tx.Exec(ctx, `DELETE FROM account_devices WHERE user_id = $1 AND device_id = $2`,
			c.UserID, id); err != nil {
			return err
		}
	}
	for i := range c.Add {
		if err := insertDevice(ctx, tx, c.UserID, &c.Add[i]); err != nil {
			return err
		}
	}
	if c.NewIdentity == nil {
		return nil
	}
	return replaceIdentity(ctx, tx, c.UserID, c.NewIdentity)
}

// resetJump is added to the versions of the tokens by a reset. The fresh
// installation does not know what the old phone may have used after the last
// backup (§3.6).
const resetJump = 100

// usedUp is where the versions of the tokens begin anew with the next account
// key. Nobody gets there but on purpose, and it must not outlive the key.
const usedUp = 1 << 31

func replaceIdentity(ctx context.Context, tx pgx.Tx, userID string, n *NewIdentity) error {
	if err := tx.QueryRow(ctx, `
		UPDATE accounts SET aik = $2,
			intro_token = $3, intro_token_ver = CASE
				WHEN $6::bigint > 0 THEN $6 WHEN intro_token_ver > $8::bigint THEN 1 ELSE intro_token_ver + $5::bigint END,
			contact_hash = $4, contact_token_ver = CASE
				WHEN $7::bigint > 0 THEN $7 WHEN contact_token_ver > $8 THEN 1 ELSE contact_token_ver + $5 END
		WHERE user_id = $1 RETURNING intro_token_ver, contact_token_ver`,
		userID, n.AIK, n.IntroToken, n.ContactHash, resetJump, int64(n.IntroTokenVer), int64(n.ContactTokenVer), usedUp).Scan(&n.IntroTokenVer, &n.ContactTokenVer); err != nil {
		return err
	}
	// No overlap: whoever had the old phone may have the tokens.
	if _, err := tx.Exec(ctx, `DELETE FROM old_contact_tokens WHERE user_id = $1`, userID); err != nil {
		return err
	}
	for _, r := range n.Resets {
		if _, err := tx.Exec(ctx, `
			INSERT INTO identity_resets (user_id, seq, statement, sig)
			SELECT $1, count(*) + 1, $2, $3 FROM identity_resets WHERE user_id = $1`,
			userID, r.Statement, r.Sig); err != nil {
			return err
		}
	}
	return nil
}

// maxTokenJump is how much higher than the stored one the version of a token may
// be. It is more than 1 so that an account goes on after an older database was
// restored (§11.1).
const maxTokenJump = 1000

func follows(k DeviceKey, ver, stored uint32) bool {
	if k.DeviceID == 0 {
		return ver > stored // it was accepted before, perhaps with a repair
	}
	return ver > stored && uint64(ver) <= uint64(stored)+maxTokenJump
}

// PutIntroToken replaces the intro token if ver follows the stored version. A
// repeat of what is stored succeeds. Device 0 stands for the journal.
func (s *Store) PutIntroToken(ctx context.Context, k DeviceKey, token []byte, ver uint32, entry Entry) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var cur, aik []byte
		var curVer uint32
		if err := tx.QueryRow(ctx, `
			SELECT intro_token, intro_token_ver, aik FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE`,
			k.UserID).Scan(&cur, &curVer, &aik); err != nil {
			return notFound(err)
		}
		if err := stillListed(ctx, tx, k); err != nil {
			return err
		}
		if ver == curVer && bytes.Equal(token, cur) {
			return nil
		}
		if !follows(k, ver, curVer) {
			return ErrConflict
		}
		if _, err := tx.Exec(ctx, `UPDATE accounts SET intro_token = $2, intro_token_ver = $3 WHERE user_id = $1`,
			k.UserID, token, ver); err != nil {
			return err
		}
		return note(ctx, tx, k.UserID, aik, entry)
	})
}

// stillListed returns ErrNotFound if the device was removed after its request
// was authenticated. The account row has to be locked: a change of the list
// takes that lock, so the answer stays true until the end of the transaction.
//
// Device 0 stands for the journal, which has changes that were accepted before.
func stillListed(ctx context.Context, tx pgx.Tx, k DeviceKey) error {
	if k.DeviceID == 0 {
		return nil
	}
	var one int
	return notFound(tx.QueryRow(ctx, `SELECT 1 FROM account_devices WHERE user_id = $1 AND device_id = $2`,
		k.UserID, k.DeviceID).Scan(&one))
}

// maxOldTokens bounds how many replaced contact tokens stay valid at once.
// Somebody who rotates more often than this within the overlap cuts off the
// contacts with the oldest tokens.
const maxOldTokens = 16

// PutContactToken replaces the contact token if ver follows the stored version.
// The old one keeps working until overlapEnd, unless stopPrevious is set, which
// ends the overlap of all earlier tokens and is allowed on a repeat too.
func (s *Store) PutContactToken(ctx context.Context, k DeviceKey, hash []byte, ver uint32, stopPrevious bool, overlapEnd time.Time, entry Entry) error {
	return s.inTx(ctx, func(tx pgx.Tx) error {
		var cur, aik []byte
		var curVer uint32
		if err := tx.QueryRow(ctx, `
			SELECT contact_hash, contact_token_ver, aik FROM accounts WHERE user_id = $1 FOR NO KEY UPDATE`,
			k.UserID).Scan(&cur, &curVer, &aik); err != nil {
			return notFound(err)
		}
		if err := stillListed(ctx, tx, k); err != nil {
			return err
		}
		repeat := ver == curVer && bytes.Equal(hash, cur)
		if !repeat && !follows(k, ver, curVer) {
			return ErrConflict
		}
		if !repeat {
			if _, err := tx.Exec(ctx, `
				INSERT INTO old_contact_tokens (user_id, ver, hash, valid_until) VALUES ($1,$2,$3,$4)`,
				k.UserID, curVer, cur, overlapEnd); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE accounts SET contact_hash = $2, contact_token_ver = $3 WHERE user_id = $1`,
				k.UserID, hash, ver); err != nil {
				return err
			}
		}
		keep := maxOldTokens
		if stopPrevious {
			keep = 0
		}
		tag, err := tx.Exec(ctx, `
			DELETE FROM old_contact_tokens WHERE user_id = $1 AND ver NOT IN (
				SELECT ver FROM old_contact_tokens WHERE user_id = $1 ORDER BY ver DESC LIMIT $2)`, k.UserID, keep)
		if err != nil {
			return err
		}
		if repeat && tag.RowsAffected() == 0 {
			return nil // nothing has changed
		}
		return note(ctx, tx, k.UserID, aik, entry)
	})
}

// DeleteAccount removes an account and everything that belongs to it, reserves
// its id for good and its username until holdUntil. by is the device that asks,
// or 0 for the journal. It returns the devices that the account had.
func (s *Store) DeleteAccount(ctx context.Context, userID string, by uint16, expectAIK []byte, statementTS int64, statement []byte, holdUntil time.Time, entry Entry) (devices []uint16, err error) {
	err = s.inTx(ctx, func(tx pgx.Tx) error {
		var aik []byte
		var username string
		if err := tx.QueryRow(ctx, `SELECT aik, username FROM accounts WHERE user_id = $1 FOR UPDATE`,
			userID).Scan(&aik, &username); err != nil {
			return notFound(err)
		}
		if !bytes.Equal(aik, expectAIK) {
			return ErrConflict
		}
		if err := stillListed(ctx, tx, DeviceKey{UserID: userID, DeviceID: by}); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT device_id FROM account_devices WHERE user_id = $1`, userID)
		if err != nil {
			return err
		}
		if devices, err = pgx.CollectRows(rows, pgx.RowTo[uint16]); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM accounts WHERE user_id = $1`, userID); err != nil {
			return err
		}
		// The files go with the next clean-up; until then nobody can read them.
		if _, err := tx.Exec(ctx, `
			UPDATE attachments SET upload_until = 'epoch', expires_at = 'epoch'
			WHERE user_id = $1`, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `
			INSERT INTO deleted_accounts (user_id, statement_ts, statement) VALUES ($1,$2,$3)`,
			userID, statementTS, statement); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `
			INSERT INTO username_reservations (username, until) VALUES ($1, $2)
			ON CONFLICT (username) DO UPDATE SET until = greatest(username_reservations.until, excluded.until)`,
			username, holdUntil)
		if err != nil {
			return err
		}
		return note(ctx, tx, userID, aik, entry)
	})
	return devices, err
}

// Deletion is what stays of a deleted account besides its reserved id.
type Deletion struct {
	TS        int64
	Statement []byte
	Resets    []Reset
}

// Deletion returns what stayed of an account id, or ErrNotFound if no such
// account was deleted.
func (s *Store) Deletion(ctx context.Context, userID string) (*Deletion, error) {
	var d Deletion
	err := s.pool.QueryRow(ctx, `SELECT statement_ts, statement FROM deleted_accounts WHERE user_id = $1`,
		userID).Scan(&d.TS, &d.Statement)
	if err != nil {
		return nil, notFound(err)
	}
	d.Resets, err = resets(ctx, s.pool, userID)
	return &d, err
}

// Deleted reports whether there was an account with this id that was deleted.
func (s *Store) Deleted(ctx context.Context, userID string) (gone bool, err error) {
	err = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM deleted_accounts WHERE user_id = $1)`, userID).Scan(&gone)
	return gone, err
}

// resets returns the chain of account keys in order.
func resets(ctx context.Context, q querier, userID string) ([]Reset, error) {
	rows, err := q.Query(ctx, `SELECT statement, sig FROM identity_resets WHERE user_id = $1 ORDER BY seq`, userID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByPos[Reset])
}

// ErrNoManifest means that a device exists but has not uploaded prekeys yet.
var ErrNoManifest = errors.New("device has no manifest")
