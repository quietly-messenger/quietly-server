package live

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// A message that a connection took and could not write is reported, so that the
// device is woken instead.
func TestUndeliveredMessagesAreReported(t *testing.T) {
	var missed []string
	h := New(Options{Ping: time.Hour, Idle: time.Hour}, nil, func(e *wire.Envelope) { missed = append(missed, e.ID) })
	got := make(chan *websocket.Conn, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := h.upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
		}
		got <- ws
	}))
	defer srv.Close()
	client, res, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	defer func() { _ = client.Close() }()

	c := &conn{ws: <-got, out: make(chan Frame, backlog), done: make(chan struct{})}
	h.conns[key{"u", 1}] = c
	for _, id := range []string{"a", "b"} {
		if !h.Deliver("u", 1, &wire.Envelope{ID: id}) {
			t.Fatal("not taken")
		}
	}
	c.close()
	if h.Deliver("u", 1, &wire.Envelope{ID: "c"}) {
		t.Error("a closed connection took a message")
	}
	h.write(c)
	if strings.Join(missed, "") != "ab" {
		t.Errorf("reported %v, want a and b", missed)
	}
}
