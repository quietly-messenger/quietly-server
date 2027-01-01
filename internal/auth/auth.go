// Package auth implements request authentication (PROTOCOL.md §5): the
// middleware that verifies each authenticated request's signature, timestamp,
// and nonce, and stashes the authenticated device in the request context.
package auth

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	qcauth "github.com/quietly-messenger/quietly-crypto/auth"
	"github.com/quietly-messenger/quietly-crypto/quietly"

	"github.com/quietly-messenger/quietly-server/internal/api"
	"github.com/quietly-messenger/quietly-server/internal/storage"
)

// DeviceStore is the subset of storage the middleware needs.
type DeviceStore interface {
	GetDevice(ctx context.Context, userID string, deviceID int) (*storage.Device, error)
	// GetUser distinguishes "device never existed" from "account deleted
	// (§12.17)": the latter must surface as device_revoked so clients wipe.
	GetUser(ctx context.Context, userID string) (*storage.User, error)
}

// maxBodyBytes bounds the request body read for signature verification.
const maxBodyBytes = 1 << 20 // 1 MiB

// nonceCacheMax bounds each nonce-cache generation. With two generations the
// cache holds at most 2*nonceCacheMax entries regardless of traffic (audit
// F-06).
const nonceCacheMax = 1 << 16

// NonceCache rejects replayed nonces within the auth window (§5.3). It keeps
// two generations of bounded size: when the current generation fills, it
// replaces the previous one. Memory is hard-bounded, and an entry is retained
// for roughly one generation's worth of traffic (documented trade-off; a
// restart still resets the window).
type NonceCache struct {
	mu      sync.Mutex
	ttl     time.Duration
	max     int
	current map[string]time.Time
	prev    map[string]time.Time
}

// NewNonceCache returns a cache that remembers a nonce for ttl.
func NewNonceCache(ttl time.Duration) *NonceCache {
	return &NonceCache{
		ttl:     ttl,
		max:     nonceCacheMax,
		current: make(map[string]time.Time),
		prev:    make(map[string]time.Time),
	}
}

// CheckAndAdd reports whether nonce is fresh (not seen within the window) and
// records it if so.
func (c *NonceCache) CheckAndAdd(nonce string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if exp, ok := c.current[nonce]; ok && now.Before(exp) {
		return false
	}
	if exp, ok := c.prev[nonce]; ok && now.Before(exp) {
		return false
	}
	if len(c.current) >= c.max {
		c.prev = c.current
		c.current = make(map[string]time.Time, c.max)
	}
	c.current[nonce] = now.Add(c.ttl)
	return true
}

// Middleware returns an http middleware that authenticates each request,
// attaching the device to the request context on success.
func Middleware(store DeviceStore, authSkew time.Duration, nonces *NonceCache) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			dev, err := authenticate(r, store, authSkew, nonces)
			if err != nil {
				api.WriteError(w, err)
				return
			}
			next.ServeHTTP(w, r.WithContext(WithDevice(r.Context(), dev)))
		})
	}
}

func authenticate(r *http.Request, store DeviceStore, authSkew time.Duration, nonces *NonceCache) (*storage.Device, error) {
	version := r.Header.Get("X-Quietly-Version")
	deviceHdr := r.Header.Get("X-Quietly-Device")
	timestampHdr := r.Header.Get("X-Quietly-Timestamp")
	nonce := r.Header.Get("X-Quietly-Nonce")
	sigHdr := r.Header.Get("X-Quietly-Signature")

	if version == "" || deviceHdr == "" || timestampHdr == "" || nonce == "" || sigHdr == "" {
		return nil, api.Errorf(api.CodeSignatureMissing, "missing X-Quietly-* headers")
	}
	if version != quietly.Version {
		return nil, api.Errorf(api.CodeVersionMismatch, "unsupported protocol version")
	}

	userID, deviceID, err := parseDeviceHeader(deviceHdr)
	if err != nil {
		return nil, api.Errorf(api.CodeSignatureInvalid, "malformed X-Quietly-Device header")
	}

	timestampMS, err := strconv.ParseInt(timestampHdr, 10, 64)
	if err != nil {
		return nil, api.Errorf(api.CodeSignatureInvalid, "malformed X-Quietly-Timestamp")
	}
	if d := time.Since(time.UnixMilli(timestampMS)); d > authSkew || -d > authSkew {
		return nil, api.Errorf(api.CodeTimestampOutOfWindow, "timestamp outside window")
	}
	// The nonce is a fixed-size value (§5.2: base64url of 16 bytes, 22 chars).
	// Rejecting anything else up front stops a caller from parking up to
	// MaxHeaderBytes per entry in the replay cache (audit M1).
	if !validNonce(nonce) {
		return nil, api.Errorf(api.CodeSignatureMissing, "malformed X-Quietly-Nonce")
	}

	dev, err := store.GetDevice(r.Context(), userID, deviceID)
	if err != nil {
		if err == storage.ErrNotFound {
			// The device row is gone. If its account is gone too, the account
			// was deleted (§12.17) and every device of it is effectively
			// revoked: report device_revoked so the client wipes (S6) rather
			// than treating the call as a transient error.
			_, uerr := store.GetUser(r.Context(), userID)
			switch {
			case uerr == storage.ErrNotFound:
				return nil, api.Errorf(api.CodeDeviceRevoked, "device revoked")
			case uerr != nil:
				return nil, api.Errorf(api.CodeInternalError, "user lookup failed")
			}
			return nil, api.Errorf(api.CodeDeviceUnknown, "device unknown")
		}
		return nil, api.Errorf(api.CodeInternalError, "device lookup failed")
	}
	if dev.RevokedAt != nil {
		return nil, api.Errorf(api.CodeDeviceRevoked, "device revoked")
	}

	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	if err != nil {
		return nil, api.Errorf(api.CodeInternalError, "read body failed")
	}
	if len(body) > maxBodyBytes {
		return nil, api.Errorf(api.CodeInvalidPayload, "body too large")
	}
	// Restore the body for the handler.
	r.Body = io.NopCloser(strings.NewReader(string(body)))

	sig, err := base64.RawURLEncoding.DecodeString(sigHdr)
	if err != nil {
		return nil, api.Errorf(api.CodeSignatureInvalid, "malformed signature")
	}
	if !qcauth.VerifyRequest(dev.IdentityKeySig, r.Method, r.URL.RequestURI(), timestampMS, nonce, body, sig) {
		return nil, api.Errorf(api.CodeSignatureInvalid, "signature does not verify")
	}
	// Record the nonce only once the request is proven authentic, and scope it
	// to the signing device (audit M1). Recording it before the signature check
	// let any unauthenticated client fill the bounded cache with junk, rotating
	// genuine nonces out and re-opening the replay window for a captured
	// request. Only a device's own signed requests can now occupy its entries.
	if !nonces.CheckAndAdd(userID+"."+strconv.Itoa(deviceID)+"|"+nonce, time.Now()) {
		return nil, api.Errorf(api.CodeNonceReplayed, "nonce replayed")
	}
	return dev, nil
}

// nonceLen is the base64url (no padding) length of the 16-byte nonce (§5.2).
const nonceLen = 22

// validNonce reports whether n is exactly 22 base64url characters decoding to
// 16 bytes.
func validNonce(n string) bool {
	if len(n) != nonceLen {
		return false
	}
	b, err := base64.RawURLEncoding.DecodeString(n)
	return err == nil && len(b) == 16
}

func parseDeviceHeader(h string) (string, int, error) {
	i := strings.LastIndexByte(h, '.')
	if i <= 0 || i == len(h)-1 {
		return "", 0, fmt.Errorf("malformed device header")
	}
	id, err := strconv.Atoi(h[i+1:])
	if err != nil || id < 1 || id > 65535 {
		return "", 0, fmt.Errorf("malformed device id")
	}
	return h[:i], id, nil
}

type ctxKey struct{}

// WithDevice attaches the authenticated device to the context.
func WithDevice(ctx context.Context, d *storage.Device) context.Context {
	return context.WithValue(ctx, ctxKey{}, d)
}

// DeviceFrom returns the authenticated device, or nil.
func DeviceFrom(ctx context.Context) *storage.Device {
	d, _ := ctx.Value(ctxKey{}).(*storage.Device)
	return d
}
