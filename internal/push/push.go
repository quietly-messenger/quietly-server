// Package push delivers content-free wakeups to a device's UnifiedPush
// endpoint (PROTOCOL.md §13.3). The push provider learns only that *some*
// device has *something* waiting.
package push

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/storage"
	"github.com/quietly-messenger/quietly-server/internal/webpush"
)

// The address rules are shared with v2.
var (
	// ValidateEndpoint is webpush.ValidateEndpoint.
	ValidateEndpoint = webpush.ValidateEndpoint
	// NewClient is webpush.NewClient.
	NewClient = webpush.NewClient
)

// Wake POSTs a content-free wakeup to a UnifiedPush endpoint.
func Wake(ctx context.Context, client *http.Client, endpoint string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint,
		strings.NewReader(`{"v":"quietly/1","type":"wake"}`))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return nil
}

// DispatcherStore is the storage subset the dispatcher needs.
type DispatcherStore interface {
	GetDevice(ctx context.Context, userID string, deviceID int) (*storage.Device, error)
	UpdatePushEndpoint(ctx context.Context, userID string, deviceID int, endpoint *string) error
}

// WakeQueue is the number of pending push wakeups the dispatcher buffers before
// dropping them. Drop-on-full is deliberate: a push is a best-effort hint, and
// the device still fetches its queue on the next connection — what must never
// happen is the submit path blocking or spawning unbounded goroutines on a
// recipient's slow push endpoint (audit F-26).
const (
	WakeQueue   = 1024
	WakeWorkers = 4
)

// wake is one queued wakeup request.
type wake struct {
	userID   string
	deviceID int
}

// Dispatcher sends wakeups and retires endpoints that keep failing.
type Dispatcher struct {
	store            DispatcherStore
	client           *http.Client
	timeout          time.Duration
	maxFailures      int
	allowInsecureDev bool
	queue            chan wake

	mu       sync.Mutex
	failures map[string]int
}

// NewDispatcher builds a dispatcher using the SSRF-hardened client and starts
// its worker pool. allowInsecureDev relaxes endpoint validation and dialing
// for local development (PUSH_ALLOW_INSECURE_DEV) — never for a deployment.
func NewDispatcher(store DispatcherStore, allowInsecureDev bool) *Dispatcher {
	d := &Dispatcher{
		store:            store,
		client:           NewClient(10*time.Second, allowInsecureDev),
		timeout:          10 * time.Second,
		maxFailures:      5,
		allowInsecureDev: allowInsecureDev,
		queue:            make(chan wake, WakeQueue),
		failures:         make(map[string]int),
	}
	for i := 0; i < WakeWorkers; i++ {
		go d.worker()
	}
	return d
}

// Enqueue schedules a wakeup without blocking the caller: the notify path runs
// inside POST /v1/messages, which must not wait on a recipient's push endpoint
// (audit F-26). If every worker is busy and the queue is full the wake is
// dropped rather than queued without bound.
func (d *Dispatcher) Enqueue(userID string, deviceID int) {
	select {
	case d.queue <- wake{userID: userID, deviceID: deviceID}:
	default:
		slog.Debug("push wake queue full; dropping wakeup", "user", userID, "device", deviceID)
	}
}

// worker drains queued wakeups until the process exits.
func (d *Dispatcher) worker() {
	for w := range d.queue {
		d.Wake(w.userID, w.deviceID)
	}
}

// Wake looks up the device's registered endpoint and sends a wakeup. Dead
// endpoints are cleared after repeated failures (audit F-09).
func (d *Dispatcher) Wake(userID string, deviceID int) {
	ctx, cancel := context.WithTimeout(context.Background(), d.timeout)
	defer cancel()

	dev, err := d.store.GetDevice(ctx, userID, deviceID)
	if err != nil || dev.PushEndpoint == nil || dev.RevokedAt != nil {
		return
	}
	if err := ValidateEndpoint(*dev.PushEndpoint, d.allowInsecureDev); err != nil {
		slog.Warn("push endpoint rejected; clearing", "error", err)
		d.clear(ctx, userID, deviceID)
		return
	}
	if err := Wake(ctx, d.client, *dev.PushEndpoint); err != nil {
		slog.Debug("push wake failed", "error", err)
		if d.fail(userID, deviceID) >= d.maxFailures {
			d.clear(ctx, userID, deviceID)
		}
		return
	}
	d.reset(userID, deviceID)
}

func deviceKey(userID string, deviceID int) string {
	return userID + ":" + strconv.Itoa(deviceID)
}

func (d *Dispatcher) fail(userID string, deviceID int) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	k := deviceKey(userID, deviceID)
	d.failures[k]++
	return d.failures[k]
}

func (d *Dispatcher) reset(userID string, deviceID int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.failures, deviceKey(userID, deviceID))
}

func (d *Dispatcher) clear(ctx context.Context, userID string, deviceID int) {
	d.reset(userID, deviceID)
	if err := d.store.UpdatePushEndpoint(ctx, userID, deviceID, nil); err != nil {
		slog.Warn("push endpoint clear failed", "error", err)
	}
}
