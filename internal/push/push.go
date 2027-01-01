// Package push delivers content-free wakeups to a device's UnifiedPush
// endpoint (PROTOCOL.md §13.3). The push provider learns only that *some*
// device has *something* waiting.
package push

import (
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/storage"
)

// maxEndpointLen bounds stored push URLs.
const maxEndpointLen = 2048

// ValidateEndpoint rejects endpoints that would turn the server into an SSRF
// probe (audit F-09): only https URLs to public hosts are accepted.
//
// allowInsecureDev (PUSH_ALLOW_INSECURE_DEV=true) relaxes this for local
// development: http URLs and loopback/private hosts are accepted so a local
// UnifiedPush distributor can be exercised end to end. The length bound, URL
// shape, userinfo/fragment ban, and the link-local/metadata address ban still
// apply.
func ValidateEndpoint(raw string, allowInsecureDev bool) error {
	if len(raw) > maxEndpointLen {
		return errors.New("push endpoint too long")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid push endpoint")
	}
	if u.Scheme != "https" && !(allowInsecureDev && u.Scheme == "http") {
		return errors.New("push endpoint must use https")
	}
	if u.Host == "" || u.User != nil || u.Fragment != "" {
		return errors.New("invalid push endpoint")
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return errors.New("invalid push endpoint")
	}
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		if !allowInsecureDev {
			return errors.New("push endpoint host not allowed")
		}
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && !isAllowedPushIP(ip, allowInsecureDev) {
		return errors.New("push endpoint host not allowed")
	}
	return nil
}

// isAllowedPushIP reports whether ip may be used as a push target. Public
// addresses always may; with allowInsecureDev, loopback and RFC 1918 private
// addresses too. Link-local addresses — including the cloud metadata range
// 169.254.0.0/16 — stay blocked even then: "development only" must not become
// a metadata-exfiltration hole on a developer's cloud box.
func isAllowedPushIP(ip net.IP, allowInsecureDev bool) bool {
	if isPublicIP(ip) {
		return true
	}
	return allowInsecureDev && (ip.IsLoopback() || ip.IsPrivate())
}

// nonPublicPrefixes are special-purpose ranges (IANA IPv4/IPv6 special-purpose
// registries) that the net.IP predicates below do not cover. Audit L2: the
// NAT64 and 6to4/Teredo prefixes embed an IPv4 address, so without them an
// endpoint such as [64:ff9b::a9fe:a9fe] reaches 169.254.169.254 through a
// NAT64 gateway on IPv6-only hosts.
var nonPublicPrefixes = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{
		"0.0.0.0/8",       // "this network"
		"100.64.0.0/10",   // CGNAT
		"192.0.0.0/24",    // IETF protocol assignments
		"192.0.2.0/24",    // TEST-NET-1
		"198.18.0.0/15",   // benchmarking
		"198.51.100.0/24", // TEST-NET-2
		"203.0.113.0/24",  // TEST-NET-3
		"240.0.0.0/4",     // reserved, incl. 255.255.255.255
		"64:ff9b::/96",    // NAT64 well-known prefix
		"64:ff9b:1::/48",  // NAT64 local-use prefix
		"100::/64",        // discard-only
		"2001::/32",       // Teredo (embeds IPv4)
		"2001:db8::/32",   // documentation
		"2002::/16",       // 6to4 (embeds IPv4)
		"fec0::/10",       // deprecated site-local
	} {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			panic(err)
		}
		out = append(out, n)
	}
	return out
}()

// isPublicIP reports whether ip is a global unicast address. It rejects
// loopback, private, link-local, multicast, unspecified, CGNAT and the other
// special-purpose ranges above — including cloud metadata addresses such as
// 169.254.169.254, directly or through an IPv4-embedding IPv6 prefix.
func isPublicIP(ip net.IP) bool {
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsUnspecified() ||
		ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() ||
		ip.IsInterfaceLocalMulticast() {
		return false
	}
	for _, n := range nonPublicPrefixes {
		if n.Contains(ip) {
			return false
		}
	}
	return true
}

// NewClient returns an HTTP client for push delivery. The dialer refuses every
// non-public resolved address (covering DNS rebinding), and redirects are not
// followed, so an allowed endpoint cannot bounce the server at an internal
// target (audit F-09). allowInsecureDev mirrors ValidateEndpoint's dev mode:
// loopback/private destinations become dialable there (and only there).
func NewClient(timeout time.Duration, allowInsecureDev bool) *http.Client {
	dialer := &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return errors.New("invalid dial address")
			}
			ip := net.ParseIP(host)
			if ip == nil || !isAllowedPushIP(ip, allowInsecureDev) {
				return errors.New("push endpoint resolves to a non-public address")
			}
			return nil
		},
	}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DialContext:           dialer.DialContext,
			TLSHandshakeTimeout:   timeout,
			ResponseHeaderTimeout: timeout,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("push endpoint redirect refused")
		},
	}
}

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
