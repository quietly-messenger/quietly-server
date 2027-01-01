package push

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/storage"
)

type fakeStore struct {
	mu      sync.Mutex
	device  *storage.Device
	cleared bool
}

func (f *fakeStore) GetDevice(context.Context, string, int) (*storage.Device, error) {
	return f.device, nil
}

func (f *fakeStore) UpdatePushEndpoint(_ context.Context, _ string, _ int, ep *string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if ep == nil {
		f.cleared = true
	}
	return nil
}

func (f *fakeStore) isCleared() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.cleared
}

// TestValidateEndpoint pins the F-09 guard and its dev-only relaxation
// (PUSH_ALLOW_INSECURE_DEV, TASK-004 R2). Without the flag the accepted set
// must stay exactly as strict as before the flag existed; with it, http and
// loopback/private targets become usable — but the metadata/link-local range
// stays blocked.
func TestValidateEndpoint(t *testing.T) {
	tests := []struct {
		name     string
		endpoint string
		allowDev bool
		wantErr  bool
	}{
		// https to public hosts: always accepted, flag or not.
		{name: "https public host default", endpoint: "https://push.example/topic"},
		{name: "https public host dev", endpoint: "https://push.example/topic", allowDev: true},
		{name: "https public ip default", endpoint: "https://93.184.216.34/topic"},
		{name: "https public ip dev", endpoint: "https://93.184.216.34/topic", allowDev: true},

		// http and private/loopback targets: only with the dev flag.
		{name: "http public host default", endpoint: "http://push.example/topic", wantErr: true},
		{name: "http public host dev", endpoint: "http://push.example/topic", allowDev: true},
		{name: "http private ip default", endpoint: "http://10.0.2.2:8080/up", wantErr: true},
		{name: "http private ip dev", endpoint: "http://10.0.2.2:8080/up", allowDev: true},
		{name: "http loopback host default", endpoint: "http://localhost:8080/up", wantErr: true},
		{name: "http loopback host dev", endpoint: "http://localhost:8080/up", allowDev: true},
		{name: "http loopback ip default", endpoint: "http://127.0.0.1:8080/up", wantErr: true},
		{name: "http loopback ip dev", endpoint: "http://127.0.0.1:8080/up", allowDev: true},
		{name: "http ipv6 loopback dev", endpoint: "http://[::1]:8080/up", allowDev: true},
		{name: "https private ip default", endpoint: "https://192.168.1.10/topic", wantErr: true},
		{name: "https private ip dev", endpoint: "https://192.168.1.10/topic", allowDev: true},
		{name: "http hostname dev", endpoint: "http://ntfy.local:8080/up", allowDev: true},
		{name: "http hostname default", endpoint: "http://ntfy.local:8080/up", wantErr: true},

		// Rejected in both modes: shape errors and dangerous address ranges.
		{name: "non-http scheme", endpoint: "ftp://push.example/topic", wantErr: true},
		{name: "non-http scheme dev", endpoint: "ftp://push.example/topic", allowDev: true, wantErr: true},
		{name: "userinfo", endpoint: "https://user:pass@push.example/topic", wantErr: true},
		{name: "userinfo dev", endpoint: "http://user:pass@10.0.2.2:8080/up", allowDev: true, wantErr: true},
		{name: "fragment", endpoint: "https://push.example/topic#frag", wantErr: true},
		{name: "fragment dev", endpoint: "http://10.0.2.2:8080/up#frag", allowDev: true, wantErr: true},
		{name: "empty host", endpoint: "https://", wantErr: true},
		{name: "empty hostname with port dev", endpoint: "http://:8080/up", allowDev: true, wantErr: true},
		{name: "metadata ip dev", endpoint: "http://169.254.169.254/latest/meta-data", allowDev: true, wantErr: true},
		{name: "link-local ipv6 dev", endpoint: "http://[fe80::1]:8080/up", allowDev: true, wantErr: true},
		{name: "unspecified ip dev", endpoint: "http://0.0.0.0:8080/up", allowDev: true, wantErr: true},
		{name: "too long", endpoint: "https://push.example/" + strings.Repeat("a", maxEndpointLen), wantErr: true},
		{name: "too long dev", endpoint: "http://10.0.2.2/" + strings.Repeat("a", maxEndpointLen), allowDev: true, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := ValidateEndpoint(tt.endpoint, tt.allowDev)
			if tt.wantErr && err == nil {
				t.Fatalf("ValidateEndpoint(%q, dev=%v) = nil, want error", tt.endpoint, tt.allowDev)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("ValidateEndpoint(%q, dev=%v) = %v, want nil", tt.endpoint, tt.allowDev, err)
			}
		})
	}
}

// TestWakeToLoopbackRequiresDevFlag is the end-to-end counterpart: the F-09
// dialer, not just the URL validator, must refuse a local distributor under the
// default config and reach it with PUSH_ALLOW_INSECURE_DEV — the QA §16.12
// wake path.
func TestWakeToLoopbackRequiresDevFlag(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ctx := context.Background()
	if err := Wake(ctx, NewClient(time.Second, false), srv.URL); err == nil {
		t.Fatal("Wake to a loopback endpoint succeeded without the dev flag; the SSRF dialer is off")
	}
	if err := Wake(ctx, NewClient(time.Second, true), srv.URL); err != nil {
		t.Fatalf("Wake to a loopback endpoint failed with the dev flag: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestEnqueueDoesNotBlockOnFullQueue pins audit F-26: the notify path must
// never wait on the wake queue. With no worker draining it, the queue fills on
// the first call and every later call must drop instead of blocking.
func TestEnqueueDoesNotBlockOnFullQueue(t *testing.T) {
	d := &Dispatcher{queue: make(chan wake, 1)}

	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 100; i++ {
			d.Enqueue("user", i)
		}
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Enqueue blocked on a full queue")
	}
	if len(d.queue) != 1 {
		t.Fatalf("queue length = %d, want 1 (excess wakes are dropped, not appended)", len(d.queue))
	}
}

// TestQueuedWakeIsProcessed proves the worker pool drains queued wakes and
// that per-device failure retirement still runs through it: the fake endpoint
// always fails, so one processed wake with maxFailures=1 must clear it.
func TestQueuedWakeIsProcessed(t *testing.T) {
	endpoint := "https://push.example/topic"
	st := &fakeStore{device: &storage.Device{PushEndpoint: &endpoint}}
	d := NewDispatcher(st, false)
	d.maxFailures = 1
	d.client = &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		return nil, errors.New("push endpoint unreachable")
	})}

	d.Enqueue("user-1", 1)

	deadline := time.Now().Add(5 * time.Second)
	for !st.isCleared() {
		if time.Now().After(deadline) {
			t.Fatal("queued wake was never processed (worker pool is not draining)")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestValidateEndpointRejectsEmbeddedAndReservedRanges is the regression test
// for audit L2.
func TestValidateEndpointRejectsEmbeddedAndReservedRanges(t *testing.T) {
	for _, host := range []string{
		"[64:ff9b::a9fe:a9fe]", // NAT64 -> 169.254.169.254
		"[64:ff9b::7f00:1]",    // NAT64 -> 127.0.0.1
		"[2002:a9fe:a9fe::1]",  // 6to4 embedding 169.254.169.254
		"[2001::1]",            // Teredo
		"[fec0::1]",            // site-local
		"0.1.2.3",
		"198.18.0.1",
		"240.0.0.1",
		"255.255.255.255",
	} {
		if err := ValidateEndpoint("https://"+host+"/push", false); err == nil {
			t.Errorf("endpoint host %s accepted", host)
		}
	}
	if err := ValidateEndpoint("https://[2606:4700::1111]/push", false); err != nil {
		t.Errorf("public IPv6 endpoint rejected: %v", err)
	}
}
