// Package federation implements the server-to-server protocol and the
// trust-service certificate model (PROTOCOL.md §16, which reserves the design;
// the detailed S2S spec is a first cut documented in docs/FEDERATION.md).
//
// A home server holds an Ed25519 identity key and a certificate signed by the
// trust service binding its domain to that key. S2S requests are signed by the
// sender server and verified by the receiver against the sender's certificate.
package federation

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"
)

// DomainS2S is the domain-separation string for S2S signatures. It is a draft;
// when the S2S spec is finalized it belongs in the shared `quietly` package.
const DomainS2S = "quietly/1 s2s"

// ServerCert binds a server domain to its Ed25519 public key, signed by the
// trust service. NotAfter is the expiry as Unix milliseconds; a certificate
// must be renewed (re-issued) before then and verifiers refuse it afterwards,
// with MaxClockSkew of grace for clock drift (audit F-03 residual).
type ServerCert struct {
	Domain    string `json:"domain"`
	PublicKey Bytes  `json:"public_key"`
	NotAfter  int64  `json:"not_after"`
	Signature Bytes  `json:"signature"`
}

// Bytes is base64url-encoded binary.
type Bytes []byte

func (b Bytes) MarshalJSON() ([]byte, error) {
	return json.Marshal(base64.RawURLEncoding.EncodeToString(b))
}

func (b *Bytes) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	dec, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return err
	}
	*b = dec
	return nil
}

// certPayload is the canonical bytes a cert signs:
// domain || 0x00 || public key || 0x00 || not_after (big-endian Unix ms). The
// expiry is inside the signed payload, so it cannot be extended without the
// trust service's key.
func certPayload(c ServerCert) []byte {
	out := make([]byte, 0, len(c.Domain)+1+len(c.PublicKey)+1+8)
	out = append(out, c.Domain...)
	out = append(out, 0x00)
	out = append(out, c.PublicKey...)
	out = append(out, 0x00)
	out = binary.BigEndian.AppendUint64(out, uint64(c.NotAfter))
	return out
}

// SignCert issues a certificate with the trust service's signing key, valid
// until notAfter.
func SignCert(tsPriv []byte, domain string, serverPub []byte, notAfter time.Time) (ServerCert, error) {
	cert := ServerCert{Domain: domain, PublicKey: serverPub, NotAfter: notAfter.UnixMilli()}
	sig, err := cryptocore.SignIdentity(tsPriv, certPayload(cert))
	if err != nil {
		return ServerCert{}, err
	}
	cert.Signature = sig
	return cert, nil
}

// VerifyCert checks a certificate against the trust service's public key and
// the verifier's clock: the signature must verify and the certificate must
// still be valid. MaxClockSkew of grace past NotAfter absorbs drift between
// the issuing and verifying hosts; a missing expiry (NotAfter <= 0) is
// malformed and rejected.
func VerifyCert(tsPub []byte, c ServerCert, now time.Time) bool {
	if len(c.PublicKey) != cryptocore.IdentityPublicKeySize || len(c.Signature) != cryptocore.SignatureSize {
		return false
	}
	if c.NotAfter <= 0 || now.UnixMilli() > c.NotAfter+MaxClockSkew.Milliseconds() {
		return false
	}
	return cryptocore.VerifyIdentitySignature(tsPub, certPayload(c), c.Signature)
}

// Recipient mirrors the C2S recipient.
type Recipient struct {
	UserID   string `json:"user_id"`
	DeviceID int    `json:"device_id"`
}

// SignedRequest is an S2S message-routing request signed by the sending server.
type SignedRequest struct {
	Version   string    `json:"v"`
	Domain    string    `json:"domain"`
	Timestamp int64     `json:"timestamp"`
	Nonce     string    `json:"nonce"`
	Recipient Recipient `json:"recipient"`
	// DeliveryToken is the recipient device's delivery token (§6), fetched by
	// the originating client exactly as for a local submission. The receiving
	// gateway checks it, so a certified peer is no more of an open relay into
	// this server than an anonymous C2S sender (audit M4).
	DeliveryToken Bytes `json:"delivery_token"`
	Sealed        Bytes `json:"sealed"`
	Signature     Bytes `json:"signature"`
}

// canonical builds the bytes a SignedRequest signs:
//
//	"quietly/1 s2s" || 0x00 || v || 0x00 || domain || 0x00 || timestamp ||
//	0x00 || nonce || 0x00 || recipient_user_id || 0x00 || recipient_device_id ||
//	0x00 || hex(SHA-256(delivery_token)) || 0x00 || hex(SHA-256(sealed))
//
// Every field the receiver acts on is covered (audit M2). Earlier drafts left
// out the recipient and version, so anyone who saw a delivery in transit —
// or the receiving server itself — could re-address it to a different device,
// or replay it against another gateway (nonce caches are per gateway), under
// the sender server's valid signature. Variable-length text fields are
// NUL-separated; the receiver rejects fields that contain NUL (see
// validFields), so the encoding is unambiguous.
func (r SignedRequest) canonical() []byte {
	sealed := sha256.Sum256(r.Sealed)
	token := sha256.Sum256(r.DeliveryToken)
	out := []byte(DomainS2S)
	for _, f := range []string{
		r.Version,
		r.Domain,
		strconv.FormatInt(r.Timestamp, 10),
		r.Nonce,
		r.Recipient.UserID,
		strconv.Itoa(r.Recipient.DeviceID),
		hex.EncodeToString(token[:]),
		hex.EncodeToString(sealed[:]),
	} {
		out = append(out, 0x00)
		out = append(out, f...)
	}
	return out
}

// validFields rejects NUL bytes in the free-text fields that canonical()
// separates with NUL, keeping the signed encoding injective.
func (r SignedRequest) validFields() bool {
	for _, f := range []string{r.Version, r.Domain, r.Nonce, r.Recipient.UserID} {
		if strings.IndexByte(f, 0x00) >= 0 {
			return false
		}
	}
	return true
}

// Sign signs the request with the sending server's identity key.
func (r *SignedRequest) Sign(serverPriv []byte) error {
	sig, err := cryptocore.SignIdentity(serverPriv, r.canonical())
	if err != nil {
		return err
	}
	r.Signature = sig
	return nil
}

// Verify checks the request signature against the sending server's public key.
func (r SignedRequest) Verify(serverPub []byte) bool {
	if len(r.Signature) != cryptocore.SignatureSize || !r.validFields() {
		return false
	}
	return cryptocore.VerifyIdentitySignature(serverPub, r.canonical(), r.Signature)
}

// DeliveryRequest is an S2S delivery: the sender's certificate plus the signed
// request, so a receiver can verify without a separate registry round-trip.
type DeliveryRequest struct {
	Cert    ServerCert    `json:"cert"`
	Request SignedRequest `json:"request"`
}

// MaxClockSkew bounds how far a delivery timestamp may be from local time. It
// complements the nonce replay check: a captured delivery stays replayable
// forever without both (audit F-03).
const MaxClockSkew = 5 * time.Minute

// VerifyDelivery checks that the certificate is valid (against the trust
// service public key, including its expiry) and not revoked, that the request
// comes from the certified domain, uses this protocol version, has a fresh
// timestamp and a signature that verifies against the certificate's public
// key, and — when replay is non-nil — that its nonce has not been seen.
//
// revoked(domain, publicKey) must report true when the trust service has
// revoked the domain OR when publicKey is not the key it currently certifies
// for that domain (audit M3). Revocation keyed on the domain alone was undone
// by re-issuing the domain, which silently re-validated every older
// certificate — including the compromised key that prompted the revocation —
// until its not_after. replay(domain, nonce) must return true only on the
// first sighting of a nonce.
func VerifyDelivery(tsPub []byte, revoked func(domain string, publicKey []byte) bool, replay func(domain, nonce string) bool, now time.Time, d DeliveryRequest) bool {
	if !VerifyCert(tsPub, d.Cert, now) {
		return false
	}
	if revoked != nil && revoked(d.Cert.Domain, d.Cert.PublicKey) {
		return false
	}
	if d.Request.Domain != d.Cert.Domain {
		return false
	}
	if d.Request.Version != Version {
		return false
	}
	ts := time.UnixMilli(d.Request.Timestamp)
	if skew := now.Sub(ts); skew > MaxClockSkew || -skew > MaxClockSkew {
		return false
	}
	if !d.Request.Verify(d.Cert.PublicKey) {
		return false
	}
	if replay != nil && !replay(d.Cert.Domain, d.Request.Nonce) {
		return false
	}
	return true
}

// Version is the protocol version an S2S request must carry.
const Version = "quietly/1"
