package wire

import (
	"encoding/base64"
	"encoding/json"
	"errors"
)

// Bytes is a binary value, in JSON base64url without padding (§1).
type Bytes []byte

// MarshalJSON implements json.Marshaler.
func (b Bytes) MarshalJSON() ([]byte, error) {
	out := make([]byte, 0, base64.RawURLEncoding.EncodedLen(len(b))+2)
	out = append(out, '"')
	out = base64.RawURLEncoding.AppendEncode(out, b)
	return append(out, '"'), nil
}

var errBase64 = errors.New("not base64url without padding")

// UnmarshalJSON implements json.Unmarshaler. Decoding is strict, so that one
// value has exactly one encoding.
func (b *Bytes) UnmarshalJSON(data []byte) error {
	if string(data) == "null" {
		*b = nil
		return nil
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return errBase64
	}
	dec, err := DecodeBytes(s)
	if err != nil {
		return err
	}
	*b = dec
	return nil
}

var strictB64 = base64.RawURLEncoding.Strict()

// DecodeBytes decodes base64url without padding, strictly.
func DecodeBytes(s string) ([]byte, error) {
	// encoding/base64 skips line breaks even in strict mode.
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' || s[i] == '\r' {
			return nil, errBase64
		}
	}
	dec, err := strictB64.DecodeString(s)
	if err != nil {
		return nil, errBase64
	}
	return dec, nil
}

// EncodeBytes is the inverse of DecodeBytes.
func EncodeBytes(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// ServerInfo is the response to GET /v2/server.
type ServerInfo struct {
	V            string    `json:"v"`
	Suites       []uint16  `json:"suites"`
	Registration string    `json:"registration"`
	Pow          PowParams `json:"pow"`
	Limits       Limits    `json:"limits"`
	VAPIDKey     Bytes     `json:"vapid_key"`
	ServerTime   int64     `json:"server_time"`
}

// PowParams describes the registration proof of work (§13.4).
type PowParams struct {
	Challenge Bytes `json:"challenge"`
	Bits      int   `json:"bits"`
	WindowMs  int64 `json:"window_ms"`
}

// Limits are the server-side parameters a client has to respect (§17).
type Limits struct {
	MaxDevices       int `json:"max_devices_per_account"`
	TokenOverlapDays int `json:"token_overlap_days"`
	MessageTTLDays   int `json:"message_ttl_days"`
	IntroPowBits     int `json:"intro_pow_bits"`
	AttMaxBytes      int `json:"att_max_bytes"`
	AttPartBytes     int `json:"att_part_bytes"`
	AttTTLDays       int `json:"att_ttl_days"`
}

// Pow is the solved registration proof of work.
type Pow struct {
	Challenge Bytes   `json:"challenge"`
	Nonce     *uint64 `json:"nonce"`
}

// Prekey is a one-time prekey pair, X25519 || ML-KEM-1024 (§4).
type Prekey struct {
	ID  uint32 `json:"id"`
	Key Bytes  `json:"key"`
}

// SignedList is a device list with its signature (§3.3).
type SignedList struct {
	List Bytes `json:"list"`
	Sig  Bytes `json:"list_sig"`
}

// SignedManifest is a prekey manifest with its signature and the one-time
// prekeys it covers (§4.1). The signed prekey is inside the manifest.
type SignedManifest struct {
	Manifest Bytes    `json:"manifest"`
	Sig      Bytes    `json:"manifest_sig"`
	OneTime  []Prekey `json:"one_time_prekeys"`
}

// CreateAccount is POST /v2/accounts (§13.3).
type CreateAccount struct {
	V            string `json:"v"`
	Username     string `json:"username"`
	Pow          Pow    `json:"pow"`
	Invite       Bytes  `json:"invite,omitempty"` // the bytes of the code
	AIK          Bytes  `json:"aik"`
	Record       Bytes  `json:"record"`
	IntroToken   Bytes  `json:"intro_token"`
	ContactToken struct {
		Hash Bytes  `json:"hash"`
		Ver  uint32 `json:"ver"`
	} `json:"contact_token"`
	SignedList
	SignedManifest
}

// AccountCreated is the 201 of POST /v2/accounts.
type AccountCreated struct {
	V        string `json:"v"`
	UserID   string `json:"user_id"`
	DeviceID uint16 `json:"device_id"`
	Username string `json:"username"`
}

// ResetStatement is one link of the chain of account keys: the statement as it
// was signed, and the signature of the old key (§3.6).
type ResetStatement struct {
	Statement Bytes `json:"statement"`
	Sig       Bytes `json:"sig"`
}

// Identity is the response to both identity lookups (§14.2).
type Identity struct {
	V          string           `json:"v"`
	UserID     string           `json:"user_id"`
	Username   string           `json:"username"`
	AIK        Bytes            `json:"aik"`
	Resets     []ResetStatement `json:"resets"`
	Records    []Bytes          `json:"records"`
	IntroToken Bytes            `json:"intro_token"`
	SignedList
}

// Bundle is the response to a bundle fetch (§4.3).
type Bundle struct {
	V        string  `json:"v"`
	UserID   string  `json:"user_id"`
	DeviceID uint16  `json:"device_id"`
	Suite    uint16  `json:"suite"`
	Manifest Bytes   `json:"manifest"`
	Sig      Bytes   `json:"manifest_sig"`
	OneTime  *Prekey `json:"one_time_prekey"`
}

// PutDeviceList is PUT /v2/device-list (§3.3). Records holds the records of
// the devices that are new in this list and nothing else.
type PutDeviceList struct {
	V string `json:"v"`
	SignedList
	Records []Bytes `json:"records"`
}

// PutPrekeys is PUT /v2/devices/self/prekeys.
type PutPrekeys struct {
	V string `json:"v"`
	SignedManifest
}

// PutIntroToken is PUT /v2/account/intro-token.
type PutIntroToken struct {
	V     string `json:"v"`
	Token Bytes  `json:"token"`
	Ver   uint32 `json:"ver"`
}

// PutContactToken is PUT /v2/account/contact-token. StopPrevious ends the
// overlap in which earlier tokens still work ("stop now", §11.1).
type PutContactToken struct {
	V            string `json:"v"`
	Hash         Bytes  `json:"hash"`
	Ver          uint32 `json:"ver"`
	StopPrevious bool   `json:"stop_previous,omitempty"`
}

// AccountState is the response to GET /v2/account/state.
type AccountState struct {
	V        string `json:"v"`
	Username string `json:"username"`

	// Versions and hashes let a device notice that the server was set back to
	// an older state, and what it lacks (§14.2). AccountFP is aik_fp of §3.4,
	// and ListHash is H(list) as in the dl field of a message. The others are
	// SHA-256.
	AccountFP        Bytes  `json:"aik_fp"`
	ListVersion      uint32 `json:"device_list_version"`
	ListHash         Bytes  `json:"device_list_hash"`
	IntroTokenVer    uint32 `json:"intro_token_ver"`
	IntroTokenHash   Bytes  `json:"intro_token_hash"`
	ContactTokenVer  uint32 `json:"contact_token_ver"`
	ContactTokenHash Bytes  `json:"contact_token_hash"`
	// ManifestID is that of the calling device, or 0 if the server has none.
	ManifestID uint32 `json:"manifest_id"`

	// StartCounter is the highest value stored before this request.
	StartCounter uint64 `json:"start_counter"`
	// PushActive says whether the server uses the push endpoint of this device.
	// It forgets endpoints that the provider does not know any more.
	PushActive bool `json:"push_active"`
}

// Restore is POST /v2/account/restore (§3.5). Record and the manifest fields
// are present only when a fresh installation restores.
type Restore struct {
	V string `json:"v"`
	SignedList
	Record Bytes `json:"record,omitempty"`
	// Records are those of devices in the list that the server lacks. With
	// Resets they are those of all devices in the list.
	Records []Bytes `json:"records,omitempty"`
	SignedManifest

	// Resets are the statements that the server lacks, because it was set back
	// to an older state (§14.2). Both tokens come with them.
	Resets       []ResetStatement `json:"resets,omitempty"`
	IntroToken   *IntroToken      `json:"intro_token,omitempty"`
	ContactToken *ContactToken    `json:"contact_token,omitempty"`
}

// IntroToken is an intro token with its version.
type IntroToken struct {
	Token Bytes  `json:"token"`
	Ver   uint32 `json:"ver"`
}

// ContactToken is the hash of a contact token with its version.
type ContactToken struct {
	Hash Bytes  `json:"hash"`
	Ver  uint32 `json:"ver"`
}

// Reset is POST /v2/account/reset (§3.6): the old key hands the account over to
// a new one and to a single new device.
type Reset struct {
	V     string         `json:"v"`
	Reset ResetStatement `json:"reset"`
	SignedList
	Record Bytes `json:"record"`
	SignedManifest
	IntroToken   Bytes `json:"intro_token"`
	ContactToken struct {
		Hash Bytes `json:"hash"`
	} `json:"contact_token"`
}

// ResetDone is the response to a reset. The versions of the new tokens go on
// from those of the old ones, which a fresh installation does not know.
type ResetDone struct {
	V               string `json:"v"`
	IntroTokenVer   uint32 `json:"intro_token_ver"`
	ContactTokenVer uint32 `json:"contact_token_ver"`
}

// ProtocolVersion implements Versioned.
func (r *Reset) ProtocolVersion() string { return r.V }

// DeleteStatement is the account key's word that the account is deleted (§3.7).
type DeleteStatement struct {
	TimestampMs uint64 `json:"timestamp"`
	Sig         Bytes  `json:"sig"`
}

// AccountDeleted goes with device_revoked when the account was deleted: the
// statement, and the history of account keys that leads from any pinned key to
// the one that signed it.
type AccountDeleted struct {
	DeleteStatement
	Resets []ResetStatement `json:"resets"`
}

// DeleteAccount is DELETE /v2/account.
type DeleteAccount struct {
	V string `json:"v"`
	DeleteStatement
}

// Tiers of an envelope: which delivery token the sender had (§11).
const (
	TierIntro   = "intro"
	TierContact = "contact"
)

// Recipient names a device.
type Recipient struct {
	UserID   string `json:"user_id"`
	DeviceID uint16 `json:"device_id"`
}

// IntroPow is the proof of work of a first-contact message (§11.2).
type IntroPow struct {
	TS    *uint64 `json:"ts"`
	Nonce *uint64 `json:"nonce"`
}

// SubmitMessage is POST /v2/messages.
type SubmitMessage struct {
	V         string    `json:"v"`
	Recipient Recipient `json:"recipient"`
	Sealed    Bytes     `json:"sealed"`
	Quiet     *bool     `json:"quiet"`
	Pow       *IntroPow `json:"pow,omitempty"`
}

// MessageAccepted is the 202 of POST /v2/messages.
type MessageAccepted struct {
	V        string `json:"v"`
	ID       string `json:"id"`
	ServerTS int64  `json:"server_ts"`
}

// Envelope is a message as its recipient gets it.
type Envelope struct {
	V            string    `json:"v"`
	ID           string    `json:"id"`
	Recipient    Recipient `json:"recipient"`
	Tier         string    `json:"tier"`
	Quiet        bool      `json:"quiet"`
	Sealed       Bytes     `json:"sealed"`
	ServerTS     int64     `json:"server_ts"`
	TTLExpiresAt int64     `json:"ttl_expires_at"`
}

// Gap tells a device that messages were refused because its queue was full
// (§11.2). It is repeated until an ack names its id.
type Gap struct {
	ID      int64 `json:"id"`
	Contact int   `json:"contact"`
	Intro   int   `json:"intro"`
	Since   int64 `json:"since"`
	Until   int64 `json:"until"`
}

// Messages is the response to GET /v2/messages.
type Messages struct {
	V         string     `json:"v"`
	Messages  []Envelope `json:"messages"`
	Remaining int        `json:"remaining"`
	Gap       *Gap       `json:"gap,omitempty"`
}

// AckMessages is POST /v2/messages/ack.
type AckMessages struct {
	V   string   `json:"v"`
	IDs []string `json:"ids"`
	Gap int64    `json:"gap,omitempty"`
}

// CreateAttachment is POST /v2/attachments (§10.2).
type CreateAttachment struct {
	V         string `json:"v"`
	Recipient string `json:"recipient"`
	Size      int64  `json:"size"`
	WriteHash Bytes  `json:"write_hash"`
}

// AttachmentCreated is the 201 of POST /v2/attachments.
type AttachmentCreated struct {
	V         string `json:"v"`
	ID        Bytes  `json:"id"`
	Parts     int    `json:"parts"`
	PartBytes int    `json:"part_bytes"`
	ExpiresAt int64  `json:"expires_at"`
}

// AttachmentParts is the response to GET /v2/attachments/parts.
type AttachmentParts struct {
	V        string `json:"v"`
	Size     int64  `json:"size"`
	Parts    int    `json:"parts"`
	Have     []int  `json:"have"`
	Complete bool   `json:"complete"`
}

// PutWake is PUT /v2/devices/self/wake. Without a hash it removes the token.
type PutWake struct {
	V    string `json:"v"`
	Hash Bytes  `json:"hash"`
}

// PutPush is PUT /v2/devices/self/push. Without an endpoint it removes the
// subscription. Activation is the value that came through the endpoint.
type PutPush struct {
	V          string  `json:"v"`
	Endpoint   *string `json:"endpoint"`
	P256DH     Bytes   `json:"p256dh"`
	Auth       Bytes   `json:"auth"`
	Activation Bytes   `json:"activation,omitempty"`
}

// PushState is the response to PUT /v2/devices/self/push.
type PushState struct {
	V      string `json:"v"`
	Active bool   `json:"active"`
}

// ProtocolVersion implements Versioned.
func (r *PutWake) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *PutPush) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *CreateAttachment) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *SubmitMessage) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *AckMessages) ProtocolVersion() string { return r.V }

// Versioned is implemented by every request body, so that one place checks v.
type Versioned interface{ ProtocolVersion() string }

// ProtocolVersion implements Versioned.
func (r *CreateAccount) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *PutDeviceList) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *PutPrekeys) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *PutIntroToken) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *PutContactToken) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *Restore) ProtocolVersion() string { return r.V }

// ProtocolVersion implements Versioned.
func (r *DeleteAccount) ProtocolVersion() string { return r.V }
