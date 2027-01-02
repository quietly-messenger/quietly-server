package reqauth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

type bad struct{}

func (bad) DeviceForAuth(context.Context, string, uint16) (*db.AuthDevice, bool, error) {
	panic("boom")
}
func (bad) Deleted(context.Context, string) (bool, error)          { return false, nil }
func (bad) Deletion(context.Context, string) (*db.Deletion, error) { return nil, nil }

// net/http goes on after a panic in a request.
func TestPanicReleasesTheDevice(t *testing.T) {
	t.Parallel()
	a := New(bad{}, []string{"h"}, time.Minute)
	var id account.UserID
	id[6], id[8] = 0x80, 0x80
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/x", http.NoBody)
	r.Host = "h"
	h := r.Header
	h.Set("X-Quietly-Version", wire.Version)
	h.Set("X-Quietly-Device", id.String()+".1")
	h.Set("X-Quietly-Timestamp", strconv.FormatInt(time.Now().UnixMilli(), 10))
	h.Set("X-Quietly-Nonce", base64.RawURLEncoding.EncodeToString(make([]byte, 16)))
	h.Set("X-Quietly-Signature", base64.RawURLEncoding.EncodeToString(make([]byte, account.SignatureSize)))
	func() {
		defer func() {
			if recover() == nil {
				t.Error("no panic")
			}
		}()
		_, _, _ = a.Authenticate(httptest.NewRecorder(), r, 1000)
	}()
	done := make(chan bool)
	go func() { a.Exclusive(id.String())(); close(done) }()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Error("the device is still in use")
	}
}
