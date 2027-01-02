// Package webpush sends encrypted messages to Web Push endpoints, as
// UnifiedPush distributors hand them out (api/v2/PROTOCOL.md §14.4): RFC 8291
// content, RFC 8292 server identification.
package webpush

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	// PublicKeySize is the size of a p256dh key and of the server's own key:
	// uncompressed points on P-256.
	PublicKeySize = 65
	// AuthSize is the size of a subscription's auth secret.
	AuthSize = 16

	// plainSize is the length every message is padded to, so that the provider
	// cannot tell one kind from another.
	plainSize  = 256
	recordSize = 4096

	ttl = 24 * time.Hour
	// topic makes a provider keep only the newest message for a phone that is
	// offline. It is the same for everyone and everything.
	topic = "quietly"
)

// Target is a subscription.
type Target struct {
	Endpoint string
	P256DH   []byte
	Auth     []byte
}

// Host names the push provider, for limits.
func (t *Target) Host() string {
	u, err := url.Parse(t.Endpoint)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// Check validates a subscription before it is stored.
func (t *Target) Check(allowInsecureDev bool) error {
	if err := ValidateEndpoint(t.Endpoint, allowInsecureDev); err != nil {
		return err
	}
	if _, err := ecdh.P256().NewPublicKey(t.P256DH); err != nil {
		return errors.New("p256dh is not a public key on P-256")
	}
	if len(t.Auth) != AuthSize {
		return errors.New("auth must be 16 bytes")
	}
	return nil
}

// ErrGone means that the provider does not know the endpoint any more.
var ErrGone = errors.New("push endpoint is gone")

// Sender sends messages in the name of this server.
type Sender struct {
	client        *http.Client
	key           *ecdsa.PrivateKey
	public        []byte
	contact       string
	allowInsecure bool
}

// NewKey returns a new server key in the form that NewSender takes.
func NewKey() ([]byte, error) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	return k.Bytes(), nil
}

// NewSender returns a Sender. contact is a URL under which a push provider can
// reach the operator.
func NewSender(key []byte, contact string, allowInsecureDev bool) (*Sender, error) {
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), key)
	if err != nil {
		return nil, fmt.Errorf("push key: %w", err)
	}
	pub, err := k.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("push key: %w", err)
	}
	return &Sender{
		client: NewClient(10*time.Second, allowInsecureDev), key: k, public: pub, contact: contact, allowInsecure: allowInsecureDev,
	}, nil
}

// PublicKey is the key that an app gives its distributor when it registers.
func (s *Sender) PublicKey() []byte { return s.public }

// Send delivers a message. Any answer but a 2xx is an error.
func (s *Sender) Send(ctx context.Context, t *Target, plaintext []byte) error {
	// Checked again, because the rules may have changed since it was stored.
	if err := t.Check(s.allowInsecure); err != nil {
		return err
	}
	body, err := Encrypt(t, plaintext)
	if err != nil {
		return err
	}
	token, err := s.token(t.Endpoint, time.Now())
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("TTL", strconv.Itoa(int(ttl/time.Second)))
	req.Header.Set("Urgency", "high")
	req.Header.Set("Topic", topic)
	req.Header.Set("Authorization", token)
	res, err := s.client.Do(req)
	if err != nil {
		// The error of net/http has the endpoint in it, which is a secret
		// between the app and its distributor.
		var u *url.Error
		if errors.As(err, &u) {
			err = u.Err
		}
		return err
	}
	_, _ = io.CopyN(io.Discard, res.Body, 4<<10)
	_ = res.Body.Close()
	switch {
	case res.StatusCode == http.StatusNotFound, res.StatusCode == http.StatusGone:
		return ErrGone
	case res.StatusCode < 200 || res.StatusCode > 299:
		return fmt.Errorf("push provider answered %d", res.StatusCode)
	}
	return nil
}

// Encrypt builds the body of a push message (RFC 8291, one record).
func Encrypt(t *Target, plaintext []byte) ([]byte, error) {
	if len(plaintext) > plainSize {
		return nil, errors.New("push message is too long")
	}
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	_, _ = rand.Read(salt) // never fails (crypto/rand)
	return encrypt(t, plaintext, plainSize-len(plaintext), as, salt)
}

func encrypt(t *Target, plaintext []byte, padding int, as *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	ua, err := ecdh.P256().NewPublicKey(t.P256DH)
	if err != nil {
		return nil, err
	}
	shared, err := as.ECDH(ua)
	if err != nil {
		return nil, err
	}
	info := "WebPush: info\x00" + string(t.P256DH) + string(as.PublicKey().Bytes())
	ikm, err := hkdf.Key(sha256.New, shared, t.Auth, info, 32)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	key, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pub := as.PublicKey().Bytes()
	out := append([]byte{}, salt...)
	out = binary.BigEndian.AppendUint32(out, recordSize)
	out = append(out, byte(len(pub)))
	out = append(out, pub...)
	// 0x02 marks the last record; zeros after it are padding.
	plain := append(append([]byte{}, plaintext...), 2)
	plain = append(plain, make([]byte, padding)...)
	return gcm.Seal(out, nonce, plain, nil), nil
}

// origin writes the origin of a URL as browsers do (RFC 6454): lower case, and
// without the default port.
func origin(u *url.URL) string {
	h := strings.ToLower(u.Host)
	switch u.Scheme {
	case "https":
		h = strings.TrimSuffix(h, ":443")
	case "http":
		h = strings.TrimSuffix(h, ":80")
	}
	return u.Scheme + "://" + h
}

// token returns the Authorization header for an endpoint (RFC 8292).
func (s *Sender) token(endpoint string, now time.Time) (string, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return "", errors.New("invalid push endpoint")
	}
	claims, err := json.Marshal(map[string]any{
		"aud": origin(u),
		"exp": now.Add(12 * time.Hour).Unix(),
		"sub": s.contact,
	})
	if err != nil {
		return "", err
	}
	b64 := base64.RawURLEncoding.EncodeToString
	msg := b64([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + b64(claims)
	h := sha256.Sum256([]byte(msg))
	r, v, err := ecdsa.Sign(rand.Reader, s.key, h[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	v.FillBytes(sig[32:])
	return "vapid t=" + msg + "." + b64(sig) + ", k=" + b64(s.public), nil
}
