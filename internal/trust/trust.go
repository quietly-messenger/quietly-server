// Package trust implements the Directory/Trust Service: a certificate
// authority that issues, lists, and revokes home-server certificates
// (PROTOCOL.md §16, README §2.4).
package trust

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/federation"
)

// DefaultCertValidity is how long issued certificates last when the CA is
// built without an explicit validity.
const DefaultCertValidity = 90 * 24 * time.Hour

// CA is the trust-service authority. It holds its own Ed25519 signing key and
// an in-memory registry of issued certificates and revocations.
type CA struct {
	mu       sync.Mutex
	tsPub    []byte
	tsPriv   []byte
	validity time.Duration
	certs    map[string]federation.ServerCert
	revoked  map[string]bool
}

// New builds a CA from the trust service's Ed25519 keypair. validity is how
// long issued certificates last (renewal is re-issuing before expiry); it
// defaults to DefaultCertValidity when not positive.
func New(tsPriv, tsPub []byte, validity time.Duration) *CA {
	if validity <= 0 {
		validity = DefaultCertValidity
	}
	return &CA{
		tsPriv:   tsPriv,
		tsPub:    tsPub,
		validity: validity,
		certs:    map[string]federation.ServerCert{},
		revoked:  map[string]bool{},
	}
}

// PublicKey returns the trust service's public key.
func (ca *CA) PublicKey() []byte { return ca.tsPub }

// Issue signs and records a certificate for a server domain, valid from now
// until now+validity (audit F-03 residual). Re-issuing a domain replaces the
// previous certificate, which is the renewal path.
func (ca *CA) Issue(domain string, serverPub []byte, now time.Time) (federation.ServerCert, error) {
	cert, err := federation.SignCert(ca.tsPriv, domain, serverPub, now.Add(ca.validity))
	if err != nil {
		return federation.ServerCert{}, err
	}
	ca.mu.Lock()
	ca.certs[domain] = cert
	ca.revoked[domain] = false
	ca.mu.Unlock()
	return cert, nil
}

// Revoke marks a domain's certificate revoked.
func (ca *CA) Revoke(domain string) {
	ca.mu.Lock()
	ca.revoked[domain] = true
	ca.mu.Unlock()
}

// IsRevoked reports whether a domain is revoked.
func (ca *CA) IsRevoked(domain string) bool {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	return ca.revoked[domain]
}

// IsKeyRevoked reports whether a certificate for domain carrying publicKey
// must be refused: the domain is revoked, unknown, or publicKey is not the key
// of the certificate currently issued for it (audit M3). Re-issuing a domain
// therefore retires every earlier key at once, and clearing a revocation by
// re-issue never re-validates a compromised key.
func (ca *CA) IsKeyRevoked(domain string, publicKey []byte) bool {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if ca.revoked[domain] {
		return true
	}
	cur, ok := ca.certs[domain]
	return !ok || !bytes.Equal(cur.PublicKey, publicKey)
}

// VerifyDelivery verifies an S2S delivery request against this CA.
func (ca *CA) VerifyDelivery(d federation.DeliveryRequest, replay func(domain, nonce string) bool, now time.Time) bool {
	return federation.VerifyDelivery(ca.tsPub, ca.IsKeyRevoked, replay, now, d)
}

// Keys returns the public key currently certified for every issued domain.
// Gateways use it to refuse certificates for superseded keys (audit M3).
func (ca *CA) Keys() map[string]federation.Bytes {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	out := make(map[string]federation.Bytes, len(ca.certs))
	for d, c := range ca.certs {
		out[d] = append(federation.Bytes(nil), c.PublicKey...)
	}
	return out
}

// Certs returns a snapshot of issued certificates with their revocation state.
func (ca *CA) Certs() map[string]bool {
	ca.mu.Lock()
	defer ca.mu.Unlock()
	out := make(map[string]bool, len(ca.certs))
	for d := range ca.certs {
		out[d] = ca.revoked[d]
	}
	return out
}

// state is the on-disk form of the CA registry.
type state struct {
	Certs   map[string]federation.ServerCert `json:"certs"`
	Revoked map[string]bool                  `json:"revoked"`
}

// Load restores issued certificates and revocations from path. A missing file
// leaves the CA empty (first boot).
func (ca *CA) Load(path string) error {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	ca.mu.Lock()
	defer ca.mu.Unlock()
	if s.Certs != nil {
		ca.certs = s.Certs
	}
	if s.Revoked != nil {
		ca.revoked = s.Revoked
	}
	return nil
}

// Save writes the CA registry to path atomically, so a restart cannot lose
// issued certificates or revocations (audit F-03).
func (ca *CA) Save(path string) error {
	ca.mu.Lock()
	b, err := json.MarshalIndent(state{Certs: ca.certs, Revoked: ca.revoked}, "", "  ")
	ca.mu.Unlock()
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
