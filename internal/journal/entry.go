// Package journal keeps every accepted change of an account in a file outside
// the database (api/v2/PROTOCOL.md §14.2, "When the server went back"). After
// an older backup of the database was restored, the server applies what the
// journal has in addition, before it accepts requests. Without that, removed
// devices and replaced account keys would be valid again.
package journal

import (
	"encoding/json"

	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// The kinds of changes.
const (
	Register = "register"
	List     = "list"  // also a restore with the recovery code
	Reset    = "reset" // also a restore that brought statements along
	Delete   = "delete"
	Intro    = "intro"
	Contact  = "contact"
)

// Entry is one change with everything that is needed to check and apply it
// again. It has no more than that: no address, no proof of work, no invite, and
// no prekeys, which must not be handed out twice.
type Entry struct {
	Type   string `json:"type"`
	At     int64  `json:"at"` // Unix milliseconds
	UserID string `json:"user_id"`

	// Key is the SHA-256 of the account key under which a list or a token was
	// changed. Versions say what is newer only under one key.
	Key wire.Bytes `json:"key,omitempty"`

	AIK     wire.Bytes   `json:"aik,omitempty"`     // register
	List    wire.Bytes   `json:"list,omitempty"`    // register, list, reset
	ListSig wire.Bytes   `json:"sig,omitempty"`     //
	Records []wire.Bytes `json:"records,omitempty"` // of the devices in the list

	Resets []wire.ResetStatement `json:"resets,omitempty"`

	// The time and signature of the account-delete statement.
	StatementSig wire.Bytes `json:"statement_sig,omitempty"`
	StatementTS  uint64     `json:"statement_ts,omitempty"`

	// Tokens that are new with this change. Of the contact token there is only
	// the hash, as in the database.
	IntroToken   wire.Bytes `json:"intro_token,omitempty"`
	IntroVer     uint32     `json:"intro_ver,omitempty"`
	ContactHash  wire.Bytes `json:"contact_hash,omitempty"`
	ContactVer   uint32     `json:"contact_ver,omitempty"`
	StopPrevious bool       `json:"stop_previous,omitempty"`

	// Until is when the contact token that was replaced ends, or when the
	// username of a deleted account is free.
	Until int64 `json:"until,omitempty"`
}

// Encode returns the entry as it is stored.
func (e *Entry) Encode() ([]byte, error) { return json.Marshal(e) }
