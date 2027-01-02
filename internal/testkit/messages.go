package testkit

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/quietly-messenger/quietly-crypto/pow"

	"github.com/quietly-messenger/quietly-server/internal/live"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Message is a submission that a test may adjust.
type Message struct {
	wire.SubmitMessage
	Token  []byte
	Source string // X-Forwarded-For, for servers that trust the test client as a proxy
}

// To prepares a message of size bytes for d with its contact token.
func To(d *Device, size int) *Message {
	quiet := false
	return &Message{
		Token: d.Acc.Contact,
		SubmitMessage: wire.SubmitMessage{
			V: wire.Version, Recipient: wire.Recipient{UserID: d.Acc.ID.String(), DeviceID: d.ID},
			Sealed: Random(size), Quiet: &quiet,
		},
	}
}

// Intro prepares a message with the intro token and a proof of work.
func Intro(t testing.TB, d *Device, size int) *Message {
	t.Helper()
	m := To(d, size)
	m.Token = d.Acc.IntroToken
	m.Prove(t, d, time.Now())
	return m
}

// Prove solves the proof of work of the test settings.
func (m *Message) Prove(t testing.TB, d *Device, at time.Time) {
	t.Helper()
	ts := uint64(at.UnixMilli())
	p := pow.Intro{TimestampMS: ts, UserID: d.Acc.ID, DeviceID: d.ID, Sealed: m.Sealed}
	nonce := must[uint64](t)(p.Solve(Settings().IntroPowBits))
	m.Pow = &wire.IntroPow{TS: &ts, Nonce: &nonce}
}

// Send submits the message.
func (m *Message) Send(t testing.TB, url string) *Response {
	t.Helper()
	h := http.Header{}
	h.Set("X-Quietly-Version", wire.Version)
	h.Set("X-Quietly-Delivery-Token", wire.EncodeBytes(m.Token))
	if m.Source != "" {
		h.Set("X-Forwarded-For", m.Source)
	}
	return Do(t, http.MethodPost, url+"/v2/messages", h, JSON(t, &m.SubmitMessage))
}

// Fetch returns the device's queue.
func (d *Device) Fetch() *wire.Messages {
	d.t.Helper()
	var out wire.Messages
	d.Call(http.MethodGet, "/v2/messages", nil).Want(d.t, http.StatusOK, "").JSON(d.t, &out)
	return &out
}

// AckAll acknowledges everything that Fetch returned.
func (d *Device) AckAll(m *wire.Messages) {
	d.t.Helper()
	in := &wire.AckMessages{V: wire.Version}
	for _, e := range m.Messages {
		in.IDs = append(in.IDs, e.ID)
	}
	d.Call(http.MethodPost, "/v2/messages/ack", in).Want(d.t, http.StatusNoContent, "")
}

// Socket is a client side of a WebSocket that reads in the background.
type Socket struct {
	t      testing.TB
	Conn   *websocket.Conn
	Frames chan live.Frame
	Closed chan struct{}
}

// Dial opens a WebSocket on path with the given headers. If the server
// refuses, the socket is nil and status says how.
func Dial(t testing.TB, url, path string, h http.Header) (sock *Socket, status int) {
	t.Helper()
	c, res, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(url, "http")+path, h)
	if res != nil {
		defer func() { _ = res.Body.Close() }()
		status = res.StatusCode
	}
	if err != nil {
		return nil, status
	}
	s := &Socket{t: t, Conn: c, Frames: make(chan live.Frame, 1000), Closed: make(chan struct{})}
	go func() {
		defer close(s.Closed)
		for {
			var f live.Frame
			if err := c.ReadJSON(&f); err != nil {
				return
			}
			s.Frames <- f
		}
	}()
	t.Cleanup(func() { _ = c.Close() })
	return s, status
}

// Connect opens the signed socket of a device.
func (d *Device) Connect() *Socket {
	d.t.Helper()
	s, status := Dial(d.t, d.URL, "/v2/ws", d.Sign(http.MethodGet, "/v2/ws", nil))
	if s == nil {
		d.t.Fatalf("no socket: status %d", status)
	}
	return s
}

// Next returns the next frame, which has to come soon and have this type.
func (s *Socket) Next(typ string) live.Frame {
	s.t.Helper()
	select {
	case f := <-s.Frames:
		if f.Type != typ {
			s.t.Fatalf("got frame %+v, want %s", f, typ)
		}
		return f
	case <-time.After(5 * time.Second):
		s.t.Fatalf("no %s frame came", typ)
		return live.Frame{}
	}
}

// Quiet checks that no frame comes for a while.
func (s *Socket) Quiet(d time.Duration) {
	s.t.Helper()
	select {
	case f := <-s.Frames:
		s.t.Fatalf("unexpected frame %+v", f)
	case <-time.After(d):
	}
}

// WaitClosed checks that the server ends the connection soon.
func (s *Socket) WaitClosed() {
	s.t.Helper()
	select {
	case <-s.Closed:
	case <-time.After(5 * time.Second):
		s.t.Fatal("the connection stays open")
	}
}
