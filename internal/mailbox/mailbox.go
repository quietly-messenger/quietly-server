// Package mailbox takes in sealed messages and hands them to their device
// (api/v2/PROTOCOL.md §11, §14.2). It knows recipients and never senders.
package mailbox

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"log/slog"
	mrand "math/rand/v2"
	"strings"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/pow"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/quota"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

const (
	// BlobMax is the largest sealed blob, IntroBlobMax the largest one that a
	// stranger may send.
	BlobMax      = 64 << 10
	IntroBlobMax = 16 << 10

	tokenSize = 32

	// introWindow is how far the time in a first-contact proof may be from now.
	introWindow = 10 * time.Minute

	// DefaultFetch and MaxFetch bound one fetch by number, maxFetchBytes by
	// content, so that a response stays a few megabytes.
	DefaultFetch  = 100
	MaxFetch      = 500
	maxFetchBytes = 4 << 20

	// MaxAck is the number of ids in one acknowledgement.
	MaxAck = 100
)

// bucket reports whether n is one of the sizes of §8.
func bucket(n int) bool {
	return n == 4<<10 || n == 8<<10 || n == IntroBlobMax || n == BlobMax
}

// Config holds the parameters of §17 that matter here.
type Config struct {
	TTL              time.Duration
	MaxJitter        time.Duration // random hold before a message becomes visible
	IntroPowBits     int
	IntroPerHour     int
	IntroQueueMax    int
	ContactPerMinute int
	ContactQueueMax  int

	// When a device that does not acknowledge a message is woken (§14.3).
	WakeGrace      time.Duration
	IntroWakePause time.Duration
}

// Deliver is called once for each stored message when it becomes visible.
type Deliver func(userID string, deviceID uint16, e *wire.Envelope)

// Service is the message queue.
type Service struct {
	store   *db.Store
	cfg     Config
	deliver Deliver
	intro   *quota.Counter
	contact *quota.Counter
	addrs   quota.Addresses
	held    chan struct{} // a slot for each message waiting for its jitter
	now     func() time.Time
}

// maxHeld bounds the timers for held messages. Above it a message is still
// fetched in time, but not announced.
const maxHeld = 10_000

// New returns a Service.
func New(store *db.Store, cfg Config, deliver Deliver) *Service {
	return &Service{
		store: store, cfg: cfg, deliver: deliver,
		intro: quota.NewCounter(time.Hour), contact: quota.NewCounter(time.Minute),
		held: make(chan struct{}, maxHeld),
		now:  time.Now,
	}
}

// rejected is the one answer to everything that is wrong on the recipient's
// side: no such account or device, or a token that does not fit (§11.2).
func rejected() error { return wire.Errorf(wire.CodeDeliveryRejected, "delivery rejected") }

// tier returns which token this is. It compares with every token of the
// account, and with something if there is no account.
func tier(r *db.Recipient, token []byte) string {
	hash := sha256.Sum256(token)
	contact := 0
	for _, h := range r.ContactHashes {
		contact |= subtle.ConstantTimeCompare(h, hash[:])
	}
	intro := subtle.ConstantTimeCompare(r.IntroToken, token)
	switch {
	case contact == 1:
		return wire.TierContact
	case intro == 1:
		return wire.TierIntro
	}
	return ""
}

// CheckContact succeeds if token is a valid contact token of the account.
// Otherwise it gives the one answer of every recipient-side failure.
func (s *Service) CheckContact(ctx context.Context, userID string, token []byte) error {
	t, err := s.authorize(ctx, userID, 0, token)
	if err == nil && t != wire.TierContact {
		err = rejected()
	}
	return err
}

// authorize returns the tier of a delivery token for a device, or for the
// account if deviceID is 0.
func (s *Service) authorize(ctx context.Context, userID string, deviceID uint16, token []byte) (string, error) {
	if _, err := account.ParseUserID(userID); err != nil || len(token) != tokenSize {
		return "", rejected()
	}
	r, err := s.store.Recipient(ctx, userID, deviceID, s.now())
	if errors.Is(err, db.ErrNotFound) {
		r = &db.Recipient{IntroToken: make([]byte, tokenSize-1), ContactHashes: [][]byte{make([]byte, tokenSize)}}
	} else if err != nil {
		return "", err
	}
	t := tier(r, token)
	if t == "" {
		return "", rejected()
	}
	return t, nil
}

// Submit serves POST /v2/messages. addr is the aggregated source address; it
// is used for counting and is stored nowhere.
func (s *Service) Submit(ctx context.Context, addr string, token []byte, in *wire.SubmitMessage) (*wire.MessageAccepted, error) {
	if in.Quiet == nil {
		return nil, wire.Errorf(wire.CodeInvalidPayload, "quiet is missing")
	}
	if len(in.Sealed) > BlobMax {
		return nil, wire.Errorf(wire.CodePayloadTooLarge, "sealed blob is larger than %d bytes", BlobMax)
	}
	if !bucket(len(in.Sealed)) {
		return nil, wire.Errorf(wire.CodeInvalidPayload, "sealed blob does not have one of the padded sizes")
	}
	if in.Recipient.DeviceID == 0 {
		return nil, rejected()
	}
	t, err := s.authorize(ctx, in.Recipient.UserID, in.Recipient.DeviceID, token)
	if err != nil {
		return nil, err
	}
	now := s.now()
	e := &db.Envelope{
		ID: newID(now), UserID: in.Recipient.UserID, DeviceID: in.Recipient.DeviceID,
		Intro: t == wire.TierIntro, Quiet: *in.Quiet, Sealed: in.Sealed,
		ServerTS: now, NotBefore: now, ExpiresAt: now.Add(s.cfg.TTL),
	}
	if s.cfg.MaxJitter > 0 {
		e.NotBefore = now.Add(mrand.N(s.cfg.MaxJitter + 1)) //nolint:gosec // not a secret
	}

	limit, hash := s.cfg.ContactQueueMax, []byte(nil)
	var remember time.Time
	if e.Intro {
		sum, err := s.checkIntro(in, now)
		if err != nil {
			return nil, err
		}
		limit, hash = s.cfg.IntroQueueMax, sum[:]
		// Until the proof cannot be used any more.
		remember = time.UnixMilli(int64(*in.Pow.TS)).Add(introWindow)
		id, ts, err := s.store.IntroAccepted(ctx, e.UserID, e.DeviceID, hash, now)
		if err == nil {
			return accepted(id, ts), nil
		}
		if !errors.Is(err, db.ErrNotFound) {
			return nil, err
		}
	}
	if err := s.charge(now, e.UserID, addr, e.Intro); err != nil {
		return nil, err
	}

	stored, err := s.store.Enqueue(ctx, e, limit, db.Wake{At: e.NotBefore.Add(s.cfg.WakeGrace), IntroPause: s.cfg.IntroWakePause}, hash, remember)
	switch {
	case errors.Is(err, db.ErrNotFound):
		return nil, rejected()
	case errors.Is(err, db.ErrQueueFull):
		if e.Intro {
			// Everybody has this token. Telling them would show when the phone
			// empties its queue (§11.2).
			return accepted(e.ID, e.ServerTS), nil
		}
		return nil, wire.Errorf(wire.CodeQueueFull, "the recipient's queue is full")
	case err != nil:
		return nil, err
	}
	if stored {
		s.release(e)
	}
	return accepted(e.ID, e.ServerTS), nil
}

func accepted(id string, ts time.Time) *wire.MessageAccepted {
	return &wire.MessageAccepted{V: wire.Version, ID: id, ServerTS: ts.UnixMilli()}
}

// checkIntro applies what §11 asks of a stranger's message.
func (s *Service) checkIntro(in *wire.SubmitMessage, now time.Time) (hash [sha256.Size]byte, err error) {
	if len(in.Sealed) > IntroBlobMax {
		return hash, wire.Errorf(wire.CodePayloadTooLarge, "with the intro token a blob has at most %d bytes", IntroBlobMax)
	}
	if in.Pow == nil || in.Pow.TS == nil || in.Pow.Nonce == nil {
		return hash, wire.Errorf(wire.CodePowInvalid, "the intro token needs a proof of work")
	}
	ts, at := *in.Pow.TS, uint64(now.UnixMilli())
	if window := uint64(introWindow.Milliseconds()); ts > at+window || ts < at-window {
		return hash, wire.Errorf(wire.CodePowStale, "proof of work is dated outside the window")
	}
	id, err := account.ParseUserID(in.Recipient.UserID)
	if err != nil {
		return hash, rejected()
	}
	proof := pow.Intro{TimestampMS: ts, UserID: id, DeviceID: in.Recipient.DeviceID, Sealed: in.Sealed}
	if !proof.Verify(*in.Pow.Nonce, s.cfg.IntroPowBits) {
		return hash, wire.Errorf(wire.CodePowInvalid, "proof of work does not hold")
	}
	return sha256.Sum256(in.Sealed), nil
}

// charge counts a message against the recipient's rate, of which one address
// may use a quarter.
func (s *Service) charge(now time.Time, userID, addr string, intro bool) error {
	counter, limit, period := s.contact, int64(s.cfg.ContactPerMinute), time.Minute
	if intro {
		counter, limit, period = s.intro, int64(s.cfg.IntroPerHour), time.Hour
	}
	if !counter.Take(now, 1,
		quota.Charge{Key: userID, Limit: limit},
		s.addrs.Charge(now, userID, addr, quota.Share(limit))) {
		return wire.RateLimited(period/4, "too many messages for this recipient")
	}
	return nil
}

// release announces a stored message as soon as it may be seen.
func (s *Service) release(e *db.Envelope) {
	if s.deliver == nil {
		return
	}
	wait := e.NotBefore.Sub(s.now())
	if wait <= 0 {
		s.deliver(e.UserID, e.DeviceID, Wire(e))
		return
	}
	select {
	case s.held <- struct{}{}:
	default:
		return
	}
	userID, deviceID, id := e.UserID, e.DeviceID, e.ID
	time.AfterFunc(wait, func() {
		defer func() { <-s.held }()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// Read it back instead of keeping the blob in memory. It may have been
		// fetched and acknowledged in the meantime.
		e, err := s.store.Envelope(ctx, userID, deviceID, id)
		if err == nil {
			s.deliver(userID, deviceID, Wire(e))
		} else if !errors.Is(err, db.ErrNotFound) {
			slog.Warn("announce a held message", "error", err)
		}
	})
}

// Wire converts a stored message to its JSON form.
func Wire(e *db.Envelope) *wire.Envelope {
	t := wire.TierContact
	if e.Intro {
		t = wire.TierIntro
	}
	return &wire.Envelope{
		V: wire.Version, ID: e.ID, Recipient: wire.Recipient{UserID: e.UserID, DeviceID: e.DeviceID},
		Tier: t, Quiet: e.Quiet, Sealed: e.Sealed,
		ServerTS: e.ServerTS.UnixMilli(), TTLExpiresAt: e.ExpiresAt.UnixMilli(),
	}
}

// Fetch serves GET /v2/messages.
func (s *Service) Fetch(ctx context.Context, userID string, deviceID uint16, limit int) (*wire.Messages, error) {
	if limit <= 0 {
		limit = DefaultFetch
	}
	q, err := s.store.Fetch(ctx, userID, deviceID, s.now(), min(limit, MaxFetch), maxFetchBytes)
	if errors.Is(err, db.ErrNotFound) {
		return nil, wire.Errorf(wire.CodeDeviceRevoked, "device is not in the current list")
	}
	if err != nil {
		return nil, err
	}
	out := &wire.Messages{V: wire.Version, Messages: []wire.Envelope{}, Remaining: q.Remaining}
	for i := range q.Envelopes {
		out.Messages = append(out.Messages, *Wire(&q.Envelopes[i]))
	}
	if g := q.Gap; g != nil {
		out.Gap = &wire.Gap{
			ID: g.Seq, Contact: g.Contact, Intro: g.Intro, Since: g.Since.UnixMilli(), Until: g.Until.UnixMilli(),
		}
	}
	return out, nil
}

// Ack serves POST /v2/messages/ack and the ack frame. It is idempotent.
func (s *Service) Ack(ctx context.Context, userID string, deviceID uint16, ids []string, gap int64) error {
	if len(ids) > MaxAck {
		return wire.Errorf(wire.CodeInvalidPayload, "at most %d ids", MaxAck)
	}
	if gap < 0 {
		return wire.Errorf(wire.CodeInvalidPayload, "gap must be the id of a gap marker")
	}
	for _, id := range ids {
		if len(id) != idLen || strings.Trim(id, idAlphabet) != "" {
			return wire.Errorf(wire.CodeInvalidPayload, "malformed message id")
		}
	}
	return s.store.Ack(ctx, userID, deviceID, ids, gap, s.now().Add(s.cfg.WakeGrace))
}

const idLen = 26

const idAlphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

var crockford = base32.NewEncoding(idAlphabet).WithPadding(base32.NoPadding)

// newID returns an id in ULID form, u48 milliseconds || 80 random bits. Unlike
// a monotonic ULID it does not count up within a millisecond: the sender sees
// the id, and neighbouring ids would tell about other people's messages.
func newID(now time.Time) string {
	// 128 bits are 25.6 characters. A ULID pads in front, so two zero bits go
	// first: shift the value right by two within 17 bytes.
	var v [16]byte
	binary.BigEndian.PutUint64(v[:8], uint64(now.UnixMilli())<<16)
	_, _ = rand.Read(v[6:]) // never fails (crypto/rand)
	var b [17]byte
	for i := 0; i < 16; i++ {
		b[i] |= v[i] >> 2
		b[i+1] = v[i] << 6
	}
	return crockford.EncodeToString(b[:])[:idLen]
}
