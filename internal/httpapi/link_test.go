package httpapi_test

import (
	"bytes"
	"net/http"
	"testing"

	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

func TestLinkMailbox(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, behindProxy)
	call := func(method string, id []byte, field string, body []byte) *testkit.Response {
		t.Helper()
		h := http.Header{}
		h.Set("X-Quietly-Link", wire.EncodeBytes(id))
		h.Set("X-Forwarded-For", "198.51.100.1")
		path := "/v2/link"
		if field != "" {
			path += "/" + field
		}
		return testkit.Do(t, method, s.URL+path, h, body)
	}
	id := testkit.Random(16)
	offer, hello := testkit.Random(6000), testkit.Random(3000)

	// Each field comes after the one before it.
	call("PUT", id, "hello", hello).Want(t, 404, wire.CodeNotFound)
	call("PUT", id, "offer", offer).Want(t, 204, "")
	call("PUT", id, "reveal", []byte{1}).Want(t, 409, wire.CodeConflict)
	call("GET", id, "hello", nil).Want(t, 404, wire.CodeNotFound)
	if r := call("GET", id, "offer", nil).Want(t, 200, ""); !bytes.Equal(r.Body, offer) || r.Header.Get("Cache-Control") != "no-store" {
		t.Error("the offer came back changed")
	}
	// And is written once; a repeat of the same bytes is fine.
	call("PUT", id, "offer", offer).Want(t, 204, "")
	call("PUT", id, "offer", hello).Want(t, 409, wire.CodeConflict)
	call("PUT", id, "hello", hello).Want(t, 204, "")
	call("PUT", id, "hello", offer).Want(t, 409, wire.CodeConflict)
	call("PUT", id, "reveal", testkit.Random(32)).Want(t, 204, "")
	call("PUT", id, "grant", testkit.Random(200_000)).Want(t, 204, "")
	if r := call("GET", id, "grant", nil).Want(t, 200, ""); len(r.Body) != 200_000 {
		t.Errorf("the grant has %d bytes", len(r.Body))
	}

	call("GET", testkit.Random(16), "offer", nil).Want(t, 404, wire.CodeNotFound)
	call("GET", id[:15], "offer", nil).Want(t, 404, wire.CodeNotFound)
	call("PUT", id[:15], "offer", offer).Want(t, 404, wire.CodeNotFound)
	call("PUT", id, "note", offer).Want(t, 404, wire.CodeNotFound)

	// Cancelling removes everything and can be repeated.
	call("DELETE", id, "", nil).Want(t, 204, "")
	call("DELETE", id, "", nil).Want(t, 204, "")
	call("GET", id, "offer", nil).Want(t, 404, wire.CodeNotFound)

	for range 19 {
		call("PUT", testkit.Random(16), "offer", offer).Want(t, 204, "")
	}
	call("PUT", testkit.Random(16), "offer", offer).Want(t, 429, wire.CodeRateLimited)
}
