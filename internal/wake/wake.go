// Package wake tells a locked phone that something arrived, and nothing else
// (api/v2/PROTOCOL.md §14.3, §14.4).
//
// The row of the device decides when it is woken: a first wake for a message,
// then only reminders until everything was acknowledged. Storing a message
// writes there when a wake is due at the latest, so neither a restart nor a
// full queue in here loses one. Until a push has gone out, the row says that
// too. What this package holds in memory only makes
// it faster.
package wake

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/quota"
	"github.com/quietly-messenger/quietly-server/internal/webpush"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

const (
	// Grace is how long a connected device has to acknowledge a message before
	// it is woken all the same: its connection may be dead without anybody
	// having noticed.
	Grace = 30 * time.Second
	// IntroPause is the time between two wakes for strangers' messages.
	IntroPause = time.Hour

	tokenSize = 32

	scanLimit = 1000

	queueSize    = 4096
	workers      = 4
	pushTimeout  = 10 * time.Second
	storeTimeout = 10 * time.Second

	// pushesPerHour bounds what one device can make the server send, and
	// accountPushes what all devices of an account can. An account can replace
	// its devices as often as it wants.
	pushesPerHour = 60
	accountPushes = 200
	// again is when a wake that could not be sent is planned once more.
	again = time.Hour

	// dropAfter is how many pushes in a row may fail before the endpoint is
	// forgotten and the app has to register one again.
	dropAfter = 10
	// activationsPerHour bounds the requests that a device can make the server
	// send to an address of its choice.
	activationsPerHour = 10
	accountActivations = 20
	// activationsAtOnce is for all accounts together, and each has one at a
	// time. They go to addresses that nobody has vouched for yet, so they must
	// not take the places of wakes.
	activationsAtOnce = 8
)

// reminders are the times between the first wake and the reminders: 15 minutes,
// one hour and six hours after it.
var reminders = []time.Duration{15 * time.Minute, 45 * time.Minute, 5 * time.Hour}

// retries are the pauses before a push is tried again. Later the reminders
// take over.
var retries = []time.Duration{10 * time.Second, time.Minute}

// message is all that a phone is ever told.
type message struct {
	Type  string     `json:"type"`
	Value wire.Bytes `json:"value,omitempty"` // activation
}

// Service sends wakes.
type Service struct {
	hold      func(userID string) (release func())
	store     *db.Store
	sender    *webpush.Sender
	insecure  bool
	scanEvery time.Duration
	sockets   *sockets
	jobs      chan job
	pushes    *dispatcher    // wakes, by provider
	trials    *dispatcher    // activations, by account
	pushed    *quota.Counter // pushes per device
	starts    *quota.Counter // activations per device
	now       func() time.Time
}

type job struct {
	device db.DeviceKey
	// arrived is set if a message has just come in, and not if a wake is due.
	arrived bool
}

// Options are the parameters of the wake socket, and whether push endpoints may
// be local.
type Options struct {
	// Hold keeps the devices of an account from being replaced until release is
	// called.
	Hold func(userID string) (release func())

	Ping, Idle       time.Duration
	Scan             time.Duration // how often to look for what is due
	AllowInsecureDev bool
}

// New returns a Service. Nothing is sent before Run.
func New(store *db.Store, sender *webpush.Sender, opts Options) *Service {
	s := &Service{
		store: store, sender: sender, insecure: opts.AllowInsecureDev, scanEvery: opts.Scan,
		jobs: make(chan job, queueSize), pushes: newDispatcher(4, 64), trials: newDispatcher(1, activationsAtOnce),
		pushed: quota.NewCounter(time.Hour),
		starts: quota.NewCounter(time.Hour), now: time.Now,
	}
	s.hold = opts.Hold
	s.sockets = newSockets(opts.Ping, opts.Idle, func(k db.DeviceKey, seq int64) {
		ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
		defer cancel()
		if err := s.store.WakeConfirmed(ctx, k, seq); err != nil {
			slog.Warn("note a confirmed wake", "error", err)
		}
	})
	return s
}

// Arrived is called for a message that is not quiet and that no connection has
// taken. It does not block.
func (s *Service) Arrived(userID string, deviceID uint16) {
	select {
	case s.jobs <- job{db.DeviceKey{UserID: userID, DeviceID: deviceID}, true}:
	default: // the next scan finds it
	}
}

// Run works until ctx ends.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() { work(ctx, s.jobs, s.handle) })
	}
	wg.Go(func() { s.pushes.run(ctx) })
	wg.Go(func() { s.trials.run(ctx) })
	s.resume(ctx, true)
	t := time.NewTicker(s.scanEvery)
	defer t.Stop()
	lost := time.NewTicker(again)
	defer lost.Stop()
	for {
		select {
		case <-ctx.Done():
			wg.Wait()
			return
		case <-t.C:
			s.scan(ctx)
		case <-lost.C:
			s.resume(ctx, false)
		}
	}
}

func work[T any](ctx context.Context, in <-chan T, fn func(context.Context, T)) {
	for {
		select {
		case <-ctx.Done():
			return
		case v := <-in:
			fn(ctx, v)
		}
	}
}

// scan handles what is due.
func (s *Service) scan(ctx context.Context) {
	due, err := s.store.DueWakes(ctx, s.now(), scanLimit)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("look for due wakes", "error", err)
		}
		return
	}
	for _, k := range due {
		s.handle(ctx, job{device: k})
	}
}

// handle decides whether the device is woken now.
func (s *Service) handle(ctx context.Context, j job) {
	fire, seq := false, int64(0)
	err := s.store.UpdateWake(ctx, j.device, s.now, func(w *db.WakeState, now time.Time) {
		fire = advance(w, now, j.arrived)
		seq = w.Seq
	})
	if err != nil {
		if !errors.Is(err, db.ErrNotFound) && ctx.Err() == nil {
			slog.Warn("wake a device", "error", err)
		}
		return
	}
	if fire && !s.sockets.wake(j.device, seq) {
		s.wakeByPush(ctx, j.device, 0)
	}
}

// advance moves the wake state and reports whether the device is woken now.
func advance(w *db.WakeState, now time.Time, arrived bool) bool {
	fire := false
	if w.Next != nil && (!w.Next.After(now) || arrived && w.Count == 0) {
		switch {
		case w.Contact.Now:
			fire = true
			w.Count = max(w.Count, 0)
			w.Next = nil
			if w.Count < len(reminders) {
				next := now.Add(reminders[w.Count])
				w.Next = &next
			}
			w.Count++
		case w.Contact.Held != nil:
			w.Next = later(w.Contact.Held)
		default:
			w.Next, w.Count = nil, 0
		}
	}
	// A message that arrives does not end the pause after the last wake.
	paused := w.IntroLast != nil && now.Sub(*w.IntroLast) < IntroPause
	if w.IntroNext != nil && (!w.IntroNext.After(now) || arrived && !paused) {
		switch {
		case w.Intro.Now:
			fire = true
			w.IntroNext, w.IntroLast = nil, &now
			if w.Intro.Held != nil {
				next := now.Add(IntroPause)
				if t := later(w.Intro.Held); t.After(next) {
					next = *t
				}
				w.IntroNext = &next
			}
		case w.Intro.Held != nil:
			w.IntroNext = later(w.Intro.Held)
		default:
			w.IntroNext = nil
		}
	}
	if fire {
		w.Pending = true
		w.Seq++
	}
	return fire
}

// later is when a message that is still held back wakes the device at the
// latest. Usually its arrival does.
func later(held *time.Time) *time.Time {
	t := held.Add(Grace)
	return &t
}

// resume sends the wakes that were decided and never sent: at the start all
// that the stop of the server cut off, and later those that got lost in an
// error and have no successor.
func (s *Service) resume(ctx context.Context, started bool) {
	waiting, err := s.store.PendingPushes(ctx, s.now(), !started)
	if err != nil {
		if ctx.Err() == nil {
			slog.Warn("look for wakes that were not sent", "error", err)
		}
		return
	}
	for _, k := range waiting {
		s.wakeByPush(ctx, k, 0)
	}
}

// wakeByPush sends a wake to the device's push endpoint, if it has one in use.
// Otherwise the wake socket gets it when it comes back.
func (s *Service) wakeByPush(ctx context.Context, k db.DeviceKey, try int) {
	sub, _ := s.subscription(ctx, k)
	if sub == nil {
		return
	}
	if !s.pushed.Take(s.now(), 1, quota.Charge{Key: k.String(), Limit: pushesPerHour}, quota.Charge{Key: k.UserID, Limit: accountPushes}) {
		s.wakeAgain(ctx, k)
		return
	}
	s.pushes.submit(sub.Host(), k.String(), func(ctx context.Context) { s.push(ctx, k, try) })
}

// subscription returns the push endpoint that a device uses, or nil, and the
// number of its last wake.
func (s *Service) subscription(ctx context.Context, k db.DeviceKey) (t *webpush.Target, seq int64) {
	sub, err := s.store.PushSubscription(ctx, k)
	if err != nil {
		if !errors.Is(err, db.ErrNotFound) && ctx.Err() == nil {
			slog.Warn("read a push subscription", "error", err)
		}
		return nil, 0
	}
	if !sub.Active {
		return nil, 0
	}
	return &webpush.Target{Endpoint: sub.Endpoint, P256DH: sub.P256DH, Auth: sub.Auth}, sub.WakeSeq
}

// wakeAgain plans a wake that could not be sent once more, if no reminder is
// coming anyway.
func (s *Service) wakeAgain(ctx context.Context, k db.DeviceKey) {
	now := s.now()
	if err := s.store.WakeAgain(ctx, k, now, now.Add(again)); err != nil && ctx.Err() == nil {
		slog.Warn("plan a wake again", "error", err)
	}
}

// push sends one wake and looks after the endpoint.
func (s *Service) push(ctx context.Context, k db.DeviceKey, try int) {
	// Read again: the device may have another endpoint by now, or be gone.
	t, seq := s.subscription(ctx, k)
	if t == nil {
		return
	}
	err := s.send(ctx, t, wakeBody)
	if ctx.Err() != nil {
		return // the server stops, and resumes this when it starts
	}
	drop := dropAfter
	if errors.Is(err, webpush.ErrGone) {
		drop = 1
	}
	if err != nil {
		slog.Debug("push failed", "error", err)
	}
	if dbErr := s.store.PushResult(ctx, k, t.Endpoint, err == nil, drop); dbErr != nil {
		slog.Warn("note the result of a push", "error", dbErr)
	}
	switch {
	case err == nil:
		if dbErr := s.store.WakeConfirmed(ctx, k, seq); dbErr != nil {
			slog.Warn("note the result of a push", "error", dbErr)
		}
	case drop == 1: // the phone goes back to its wake socket
	case try < len(retries):
		time.AfterFunc(retries[try], func() {
			// The phone may have caught up in the meantime.
			if pending, _, err := s.store.WakePending(ctx, k, s.now()); err == nil && pending {
				s.wakeByPush(ctx, k, try+1)
			}
		})
	default:
		s.wakeAgain(ctx, k)
	}
}

func (s *Service) send(ctx context.Context, t *webpush.Target, body []byte) error {
	ctx, cancel := context.WithTimeout(ctx, pushTimeout)
	defer cancel()
	return s.sender.Send(ctx, t, body)
}

// activate sends the one-time value that proves that an endpoint reaches the
// app, as long as it is the last one that the device asked for.
func (s *Service) activate(k db.DeviceKey, t *webpush.Target, value []byte, try int) {
	hash := sha256.Sum256(value)
	s.trials.submit(k.UserID, k.String(), func(ctx context.Context) {
		if !s.awaits(ctx, k, hash[:]) {
			return
		}
		if err := s.send(ctx, t, mustJSON(message{Type: "activate", Value: value})); err != nil && ctx.Err() == nil {
			slog.Debug("push activation failed", "error", err)
			if try < len(retries) {
				time.AfterFunc(retries[try], func() {
					// Not to push aside a newer value that waits for its turn.
					if s.awaits(ctx, k, hash[:]) {
						s.activate(k, t, value, try+1)
					}
				})
			}
		}
	})
}

// awaits reports whether a device's subscription waits for this value.
func (s *Service) awaits(ctx context.Context, k db.DeviceKey, hash []byte) bool {
	cur, err := s.store.PushSubscription(ctx, k)
	return err == nil && !cur.Active && subtle.ConstantTimeCompare(cur.Challenge, hash) == 1
}

var wakeBody = mustJSON(message{Type: "wake"})

func mustJSON(v any) []byte {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

// PutWake serves PUT /v2/devices/self/wake.
func (s *Service) PutWake(ctx context.Context, k db.DeviceKey, hash []byte) error {
	if len(hash) == 0 {
		hash = nil
	} else if len(hash) != sha256.Size {
		return wire.Errorf(wire.CodeInvalidPayload, "hash must be %d bytes", sha256.Size)
	}
	changed, err := s.store.PutWakeHash(ctx, k, hash)
	if errors.Is(err, db.ErrConflict) {
		return wire.Errorf(wire.CodeConflict, "this token is taken; choose a random one")
	}
	if changed {
		s.sockets.drop(k)
	}
	return err
}

// PutPush serves PUT /v2/devices/self/push and reports whether the
// subscription is in use. Without an endpoint it removes the subscription.
// Otherwise it sends a one-time value to the endpoint, and the subscription is
// used once the app has returned it (§14.4).
func (s *Service) PutPush(ctx context.Context, k db.DeviceKey, in *wire.PutPush) (active bool, err error) {
	if in.Endpoint == nil {
		return false, gone(s.store.PutPush(ctx, k, nil))
	}
	t := &webpush.Target{Endpoint: *in.Endpoint, P256DH: in.P256DH, Auth: in.Auth}
	if err := t.Check(s.insecure); err != nil {
		return false, wire.Errorf(wire.CodeInvalidPayload, "%v", err)
	}
	cur, err := s.store.PushSubscription(ctx, k)
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return false, err
	}
	if cur != nil && cur.Endpoint == t.Endpoint && string(cur.P256DH) == string(t.P256DH) &&
		subtle.ConstantTimeCompare(cur.Auth, t.Auth) == 1 {
		if cur.Active {
			return true, nil
		}
		if len(in.Activation) > 0 {
			hash := sha256.Sum256(in.Activation)
			ok, err := s.store.ActivatePush(ctx, k, t.Endpoint, hash[:])
			if err != nil {
				return false, err
			}
			if !ok {
				return false, wire.Errorf(wire.CodeConflict, "this activation value is not the last one that was sent")
			}
			// Whoever has push holds no socket. One that is left over would
			// swallow wakes until it times out.
			s.sockets.drop(k)
			return true, nil
		}
	} else if len(in.Activation) > 0 {
		return false, wire.Errorf(wire.CodeConflict, "this activation value belongs to another subscription")
	}
	if !s.starts.Take(s.now(), 1, quota.Charge{Key: k.String(), Limit: activationsPerHour}, quota.Charge{Key: k.UserID, Limit: accountActivations}) {
		return false, wire.RateLimited(time.Hour/activationsPerHour, "too many push registrations")
	}
	value := make([]byte, tokenSize)
	_, _ = rand.Read(value) // never fails (crypto/rand)
	hash := sha256.Sum256(value)
	err = gone(s.store.PutPush(ctx, k, &db.Push{Endpoint: t.Endpoint, P256DH: t.P256DH, Auth: t.Auth, Challenge: hash[:]}))
	if err != nil {
		return false, err
	}
	s.activate(k, t, value, 0)
	return false, nil
}

// gone turns a missing row into the error for a device that was removed after
// its request was authenticated.
func gone(err error) error {
	if errors.Is(err, db.ErrNotFound) {
		return wire.Errorf(wire.CodeDeviceRevoked, "device is not in the current list")
	}
	return err
}

// PushKey is the server's key for Web Push, for GET /v2/server.
func (s *Service) PushKey() []byte { return s.sender.PublicKey() }

// Drop closes the wake socket of a device that was removed.
func (s *Service) Drop(userID string, deviceID uint16) {
	s.sockets.drop(db.DeviceKey{UserID: userID, DeviceID: deviceID})
}

// Close ends all wake sockets.
func (s *Service) Close() { s.sockets.close() }
