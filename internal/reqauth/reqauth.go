// Package reqauth checks signed requests (api/v2/PROTOCOL.md §14.1).
package reqauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Caller is an authenticated device of the current signed list.
type Caller struct {
	// Release ends the use of the device. Later calls do nothing.
	Release func()

	UserID   string
	DeviceID uint16
	Primary  bool
	// Device is the device as its signed record describes it.
	Device *account.Device
}

// Devices is the lookup that authentication needs.
type Devices interface {
	DeviceForAuth(ctx context.Context, userID string, deviceID uint16) (d *db.AuthDevice, removed bool, err error)
	Deleted(ctx context.Context, userID string) (bool, error)
	Deletion(ctx context.Context, userID string) (*db.Deletion, error)
}

// Auth verifies requests.
type Auth struct {
	devices Devices
	hosts   map[string]bool
	skew    time.Duration
	nonces  *nonceCache
	now     func() time.Time

	// inUse keeps a device from being replaced by another one with the same id
	// while a request of it is being served. Accounts share the locks.
	inUse [256]sync.RWMutex
}

// Exclusive waits until no request of a device of the account is being served,
// and keeps new ones waiting until release is called. After a reset or a
// restore, a new device may have the id of an old one (§3.6).
func (a *Auth) Exclusive(userID string) (release func()) {
	l := a.lock(userID)
	l.Lock()
	return l.Unlock
}

// Shared keeps the devices of an account from being replaced until release is
// called.
func (a *Auth) Shared(userID string) (release func()) {
	l := a.lock(userID)
	l.RLock()
	return sync.OnceFunc(l.RUnlock)
}

func (a *Auth) lock(userID string) *sync.RWMutex {
	h := sha256.Sum256([]byte(userID))
	return &a.inUse[h[0]]
}

// New returns an Auth. hosts are the names under which clients reach this
// server, in the form of NormalizeHost.
func New(devices Devices, hosts []string, skew time.Duration) *Auth {
	a := &Auth{
		devices: devices,
		hosts:   map[string]bool{},
		skew:    skew,
		nonces:  newNonceCache(2 * skew),
		now:     time.Now,
	}
	for _, h := range hosts {
		a.hosts[h] = true
	}
	return a
}

// NormalizeHost returns the form of a host name that is signed: lower case,
// with the port only if it is not 443.
func NormalizeHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(h), ":443")
}

// Request is a request whose headers were read and whose signature was not
// checked yet.
type Request struct {
	UserID   string
	DeviceID uint16

	signed account.Request
	sig    []byte
}

// Body returns the body that the signature covers.
func (q *Request) Body() []byte { return q.signed.Body }

// Host returns the name under which the client reached this server.
func (q *Request) Host() string { return q.signed.Host }

// Read takes the authentication headers from r and checks everything that does
// not need a key. It does not read the body.
func (a *Auth) Read(r *http.Request) (*Request, error) {
	h := r.Header
	version, device, ts, nonce, sig := h.Get("X-Quietly-Version"), h.Get("X-Quietly-Device"),
		h.Get("X-Quietly-Timestamp"), h.Get("X-Quietly-Nonce"), h.Get("X-Quietly-Signature")
	if version == "" || device == "" || ts == "" || nonce == "" || sig == "" {
		return nil, wire.Errorf(wire.CodeSignatureMissing, "missing X-Quietly-* headers")
	}
	if version != wire.Version {
		return nil, wire.Errorf(wire.CodeVersionMismatch, "unsupported protocol version")
	}
	// RequestURI is the path exactly as it was sent, which is what was signed.
	q := &Request{signed: account.Request{
		Host: NormalizeHost(r.Host), Method: r.Method, Path: r.RequestURI, Nonce: nonce,
	}}
	var err error
	if q.UserID, q.DeviceID, err = parseDevice(device); err != nil {
		return nil, wire.Errorf(wire.CodeSignatureMissing, "malformed X-Quietly-Device")
	}
	if q.signed.TimestampMS, err = strconv.ParseInt(ts, 10, 64); err != nil || strconv.FormatInt(q.signed.TimestampMS, 10) != ts {
		return nil, wire.Errorf(wire.CodeSignatureMissing, "malformed X-Quietly-Timestamp")
	}
	if b, err := wire.DecodeBytes(nonce); err != nil || len(b) != 16 {
		return nil, wire.Errorf(wire.CodeSignatureMissing, "malformed X-Quietly-Nonce")
	}
	if q.sig, err = wire.DecodeBytes(sig); err != nil || len(q.sig) != account.SignatureSize {
		return nil, wire.Errorf(wire.CodeSignatureMissing, "malformed X-Quietly-Signature")
	}
	if err := a.checkTime(q); err != nil {
		return nil, err
	}
	// The name is part of what was signed. Accepting any name would let another
	// server pass on requests that were meant for it.
	if !a.hosts[q.signed.Host] {
		return nil, wire.Errorf(wire.CodeSignatureInvalid, "this server does not answer to this host name")
	}
	return q, nil
}

func (a *Auth) checkTime(q *Request) error {
	if d := a.now().Sub(time.UnixMilli(q.signed.TimestampMS)); d > a.skew || d < -a.skew {
		return wire.Errorf(wire.CodeTimestampOutOfWindow, "timestamp outside window")
	}
	return nil
}

// ReadBody reads the body of r into q.
func (q *Request) ReadBody(w http.ResponseWriter, r *http.Request, limit int64) error {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return wire.Errorf(wire.CodePayloadTooLarge, "request body too large")
		}
		return wire.Errorf(wire.CodeInvalidPayload, "could not read the request body")
	}
	q.signed.Body = b
	return nil
}

// VerifyKey checks the signature of q under a key that came with the request
// itself. Anybody can make such a key and name any account with it, so the
// nonce is not recorded: that would let strangers use up the room of a device.
// The caller needs another reason why a repeat does no harm.
func (a *Auth) VerifyKey(q *Request, dsk []byte) error {
	// Again, because reading the body may have taken a while.
	if err := a.checkTime(q); err != nil {
		return err
	}
	if err := q.signed.Verify(dsk, q.sig); err != nil {
		return wire.Errorf(wire.CodeSignatureInvalid, "signature does not verify")
	}
	return nil
}

// Verify checks the signature of q under dsk, the stored key of the device that
// q names, and then records the nonce (v1 §5.3).
func (a *Auth) Verify(q *Request, dsk []byte) error {
	if err := a.VerifyKey(q, dsk); err != nil {
		return err
	}
	// By key and not by id, which a new device may have again.
	key := sha256.Sum256(dsk)
	device := string(key[:16])
	switch a.nonces.add(a.now(), device, q.signed.Nonce) {
	case nonceReplayed:
		return wire.Errorf(wire.CodeNonceReplayed, "nonce replayed")
	case nonceFull:
		return wire.RateLimited(a.skew, "too many signed requests")
	}
	return nil
}

// Authenticate reads and verifies a request of an existing device. Its key is
// the one in the current signed list. The caller has to call Release when the
// request is done, and earlier before anything that can take long: a reset
// waits for it, and then other accounts wait for the reset.
func (a *Auth) Authenticate(w http.ResponseWriter, r *http.Request, bodyLimit int64) (*Caller, *Request, error) {
	q, err := a.Read(r)
	if err != nil {
		return nil, nil, err
	}
	if r.ContentLength != 0 {
		// The body of somebody unknown is not read.
		if _, err := a.lookup(r.Context(), q); err != nil {
			return nil, nil, err
		}
	}
	if err := q.ReadBody(w, r, bodyLimit); err != nil {
		return nil, nil, err
	}
	release := a.Shared(q.UserID)
	ok := false
	defer func() {
		if !ok { // also after a panic
			release()
		}
	}()
	d, err := a.lookup(r.Context(), q)
	if err != nil {
		return nil, nil, err
	}
	rec, err := account.ParseRecord(d.Record)
	if err != nil {
		return nil, nil, fmt.Errorf("stored record: %w", err)
	}
	if err := a.Verify(q, rec.DSK); err != nil {
		return nil, nil, err
	}
	ok = true
	return &Caller{
		Release: release,
		UserID:  q.UserID, DeviceID: q.DeviceID, Primary: d.Primary,
		Device: &account.Device{UserID: rec.UserID, DeviceID: rec.DeviceID, Primary: d.Primary, DSK: rec.DSK, IDK: rec.IDK},
	}, q, nil
}

func (a *Auth) lookup(ctx context.Context, q *Request) (*db.AuthDevice, error) {
	d, removed, err := a.devices.DeviceForAuth(ctx, q.UserID, q.DeviceID)
	if err == nil {
		return d, nil
	}
	if !db.IsMissing(err) {
		return nil, err
	}
	if removed {
		return nil, wire.Errorf(wire.CodeDeviceRevoked, "device is not in the current list")
	}
	// The account may have been deleted. Its other devices get the signed
	// statement along, because they do not take this server's word for it
	// (§3.7).
	gone, err := a.devices.Deleted(ctx, q.UserID)
	if err != nil {
		return nil, err
	}
	if gone {
		e := wire.Errorf(wire.CodeDeviceRevoked, "account deleted")
		e.DeletedUser = q.UserID
		return nil, e
	}
	return nil, wire.Errorf(wire.CodeDeviceUnknown, "device unknown")
}

// Deletion returns what the other devices of a deleted account need to believe
// it. It can take megabytes, and nobody has proved anything at this point, so
// the caller has to meter it.
func (a *Auth) Deletion(ctx context.Context, userID string) (*wire.AccountDeleted, error) {
	gone, err := a.devices.Deletion(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := &wire.AccountDeleted{
		DeleteStatement: wire.DeleteStatement{TimestampMs: uint64(gone.TS), Sig: gone.Statement},
		Resets:          []wire.ResetStatement{},
	}
	for _, r := range gone.Resets {
		out.Resets = append(out.Resets, wire.ResetStatement{Statement: r.Statement, Sig: r.Sig})
	}
	return out, nil
}

var errDevice = errors.New("malformed device")

func parseDevice(s string) (user string, id uint16, err error) {
	user, dev, ok := strings.Cut(s, ".")
	if _, err := account.ParseUserID(user); !ok || err != nil {
		return "", 0, errDevice
	}
	id, err = wire.ParseDeviceID(dev)
	return user, id, err
}
