package federation_test

import (
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-crypto/cryptocore"

	"github.com/quietly-messenger/quietly-server/internal/federation"
)

func newDelivery(t *testing.T, now time.Time) (tsPub, tsPriv []byte, d federation.DeliveryRequest) {
	t.Helper()
	ts, err := cryptocore.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	server, err := cryptocore.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cert, err := federation.SignCert(ts.PrivateKey, "a.example", server.PublicKey, now.Add(90*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	req := federation.SignedRequest{
		Version:       "quietly/1",
		Domain:        "a.example",
		Timestamp:     now.UnixMilli(),
		Nonce:         "nonce-1",
		Recipient:     federation.Recipient{UserID: "7c9e6679-7425-40de-944b-e07fc1f90ae7", DeviceID: 1},
		DeliveryToken: []byte("token"),
		Sealed:        []byte("sealed-bytes"),
	}
	if err := req.Sign(server.PrivateKey); err != nil {
		t.Fatal(err)
	}
	return ts.PublicKey, ts.PrivateKey, federation.DeliveryRequest{Cert: cert, Request: req}
}

func TestVerifyDeliveryAcceptsValidRequest(t *testing.T) {
	now := time.Now()
	tsPub, _, d := newDelivery(t, now)
	if !federation.VerifyDelivery(tsPub, nil, nil, now, d) {
		t.Fatal("valid delivery rejected")
	}
}

func TestVerifyDeliveryRejectsTampering(t *testing.T) {
	now := time.Now()
	tsPub, tsPriv, d := newDelivery(t, now)

	t.Run("stale timestamp", func(t *testing.T) {
		if federation.VerifyDelivery(tsPub, nil, nil, now.Add(federation.MaxClockSkew+time.Minute), d) {
			t.Fatal("stale timestamp accepted")
		}
	})
	t.Run("future timestamp", func(t *testing.T) {
		if federation.VerifyDelivery(tsPub, nil, nil, now.Add(-(federation.MaxClockSkew + time.Minute)), d) {
			t.Fatal("future timestamp accepted")
		}
	})
	t.Run("revoked domain", func(t *testing.T) {
		revoked := func(domain string, _ []byte) bool { return domain == "a.example" }
		if federation.VerifyDelivery(tsPub, revoked, nil, now, d) {
			t.Fatal("revoked domain accepted")
		}
	})
	t.Run("tampered sealed blob", func(t *testing.T) {
		bad := d
		bad.Request.Sealed = []byte("different-bytes")
		if federation.VerifyDelivery(tsPub, nil, nil, now, bad) {
			t.Fatal("tampered payload accepted")
		}
	})
	t.Run("domain mismatch between cert and request", func(t *testing.T) {
		bad := d
		bad.Request.Domain = "b.example"
		if federation.VerifyDelivery(tsPub, nil, nil, now, bad) {
			t.Fatal("mismatched request domain accepted")
		}
	})
	t.Run("wrong trust key", func(t *testing.T) {
		other, err := cryptocore.GenerateIdentityKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		if federation.VerifyDelivery(other.PublicKey, nil, nil, now, d) {
			t.Fatal("cert accepted under a different trust key")
		}
	})
	t.Run("expired certificate", func(t *testing.T) {
		cert, err := federation.SignCert(tsPriv, "a.example", d.Cert.PublicKey, now.Add(-time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		expired := d
		expired.Cert = cert
		if federation.VerifyDelivery(tsPub, nil, nil, now, expired) {
			t.Fatal("expired certificate accepted")
		}
	})
	t.Run("certificate within clock-skew grace", func(t *testing.T) {
		cert, err := federation.SignCert(tsPriv, "a.example", d.Cert.PublicKey, now.Add(-time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		grace := d
		grace.Cert = cert
		if !federation.VerifyDelivery(tsPub, nil, nil, now, grace) {
			t.Fatal("certificate one minute past expiry rejected; MaxClockSkew grace should apply")
		}
	})
}

func TestVerifyDeliveryReplayProtection(t *testing.T) {
	now := time.Now()
	tsPub, _, d := newDelivery(t, now)

	seen := map[string]bool{}
	replay := func(domain, nonce string) bool {
		key := domain + "|" + nonce
		if seen[key] {
			return false
		}
		seen[key] = true
		return true
	}
	if !federation.VerifyDelivery(tsPub, nil, replay, now, d) {
		t.Fatal("first delivery rejected")
	}
	if federation.VerifyDelivery(tsPub, nil, replay, now, d) {
		t.Fatal("replayed delivery accepted")
	}
}

func TestVerifyCertRejectsMalformed(t *testing.T) {
	ts, err := cryptocore.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	server, err := cryptocore.GenerateIdentityKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	cert, err := federation.SignCert(ts.PrivateKey, "a.example", server.PublicKey, now.Add(24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if !federation.VerifyCert(ts.PublicKey, cert, now) {
		t.Fatal("valid cert rejected")
	}
	short := cert
	short.Signature = short.Signature[:32]
	if federation.VerifyCert(ts.PublicKey, short, now) {
		t.Fatal("short signature accepted")
	}
	moved := cert
	moved.Domain = "b.example"
	if federation.VerifyCert(ts.PublicKey, moved, now) {
		t.Fatal("domain swap accepted")
	}
	extended := cert
	extended.NotAfter += 24 * time.Hour.Milliseconds()
	if federation.VerifyCert(ts.PublicKey, extended, now) {
		t.Fatal("extended expiry accepted; not_after must be inside the signature")
	}
	if federation.VerifyCert(ts.PublicKey, cert, now.Add(25*time.Hour)) {
		t.Fatal("expired cert accepted")
	}
	// A correctly signed certificate with a zero expiry is malformed, not
	// "valid forever".
	epoch, err := federation.SignCert(ts.PrivateKey, "a.example", server.PublicKey, time.UnixMilli(0))
	if err != nil {
		t.Fatal(err)
	}
	if epoch.NotAfter != 0 {
		t.Fatalf("test setup: NotAfter = %d, want 0", epoch.NotAfter)
	}
	if federation.VerifyCert(ts.PublicKey, epoch, now) {
		t.Fatal("cert with zero expiry accepted")
	}
}

// TestSignatureCoversEveryField is the regression test for audit M2: every
// field the receiving gateway acts on must be covered by the sender server's
// signature, so a captured delivery cannot be re-addressed or replayed against
// a different recipient.
func TestSignatureCoversEveryField(t *testing.T) {
	now := time.Now()
	tsPub, _, d := newDelivery(t, now)
	mutations := map[string]func(r *federation.SignedRequest){
		"recipient user":   func(r *federation.SignedRequest) { r.Recipient.UserID = "11111111-1111-4111-8111-111111111111" },
		"recipient device": func(r *federation.SignedRequest) { r.Recipient.DeviceID = 2 },
		"delivery token":   func(r *federation.SignedRequest) { r.DeliveryToken = []byte("other") },
		"sealed":           func(r *federation.SignedRequest) { r.Sealed = []byte("other") },
		"nonce":            func(r *federation.SignedRequest) { r.Nonce = "nonce-2" },
		"timestamp":        func(r *federation.SignedRequest) { r.Timestamp++ },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			bad := d
			mutate(&bad.Request)
			if federation.VerifyDelivery(tsPub, nil, nil, now, bad) {
				t.Fatalf("delivery with modified %s still verifies", name)
			}
		})
	}
	t.Run("version", func(t *testing.T) {
		bad := d
		bad.Request.Version = "quietly/2"
		if federation.VerifyDelivery(tsPub, nil, nil, now, bad) {
			t.Fatal("wrong version accepted")
		}
	})
	t.Run("NUL in a text field", func(t *testing.T) {
		bad := d
		bad.Request.Nonce = "a\x00b"
		if federation.VerifyDelivery(tsPub, nil, nil, now, bad) {
			t.Fatal("NUL-bearing nonce accepted")
		}
	})
}

// TestRevocationIsBoundToTheKey checks that the revoked callback receives the
// certificate's key, so a superseded key can be refused (audit M3).
func TestRevocationIsBoundToTheKey(t *testing.T) {
	now := time.Now()
	tsPub, _, d := newDelivery(t, now)
	current := append([]byte(nil), d.Cert.PublicKey...)
	current[0] ^= 0xff // the trust service now certifies a different key
	revoked := func(domain string, pub []byte) bool { return string(pub) != string(current) }
	if federation.VerifyDelivery(tsPub, revoked, nil, now, d) {
		t.Fatal("certificate for a superseded key accepted")
	}
}
