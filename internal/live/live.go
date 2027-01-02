// Package live holds the signed WebSocket connections of devices
// (api/v2/PROTOCOL.md §14.2, GET /v2/ws).
package live

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/quietly-messenger/quietly-server/internal/ratelimit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

const (
	writeTimeout = 10 * time.Second
	// readLimit is enough for an ack of 100 ids.
	readLimit = 8 << 10
	// backlog is how many frames may wait for a slow connection. Above it the
	// connection is closed: the device fetches its queue when it is back.
	backlog = 32

	// A connection is authenticated once, so its frames need a limit of their
	// own (audit L3).
	framesPerSecond = 20
	frameBurst      = 100
)

// Frame is a JSON text frame in either direction.
type Frame struct {
	Type string `json:"type"`
	V    string `json:"v"`

	Envelope    *wire.Envelope `json:"envelope,omitempty"`            // message
	ListVersion uint32         `json:"device_list_version,omitempty"` // account
	Code        wire.Code      `json:"code,omitempty"`                // error
	Message     string         `json:"message,omitempty"`             // error
	IDs         []string       `json:"ids,omitempty"`                 // ack
	Gap         int64          `json:"gap,omitempty"`                 // ack
}

// Options are the lifecycle parameters.
type Options struct {
	Ping time.Duration // how often the server pings
	Idle time.Duration // close after this long without any traffic
}

// Ack deletes messages that a device has stored.
type Ack func(ctx context.Context, userID string, deviceID uint16, ids []string, gap int64) error

// Missed is called for a message that was given to a connection and could not
// be written to it.
type Missed func(e *wire.Envelope)

type key struct {
	userID   string
	deviceID uint16
}

// Hub knows the live connection of each device, at most one per device.
type Hub struct {
	opts     Options
	ack      Ack
	missed   Missed
	upgrader websocket.Upgrader

	mu    sync.Mutex
	conns map[key]*conn
}

// New returns an empty hub. missed may be nil.
func New(opts Options, ack Ack, missed Missed) *Hub {
	return &Hub{
		opts: opts, ack: ack, missed: missed, conns: map[key]*conn{},
		// Apps send no Origin. A browser does, and there is no web client, so a
		// request with one comes from a page that has no business here.
		upgrader: websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" }},
	}
}

type conn struct {
	ws   *websocket.Conn
	out  chan Frame
	done chan struct{}

	mu     sync.Mutex // orders send before close, so that no frame is lost silently
	closed bool
}

func (c *conn) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	close(c.done)
	_ = c.ws.Close()
}

// send hands a frame to the writer. It reports false if the connection is gone
// or too slow, and closes it in the second case.
func (c *conn) send(f Frame) bool {
	c.mu.Lock()
	ok := false
	if !c.closed {
		select {
		case c.out <- f:
			ok = true
		default:
		}
	}
	c.mu.Unlock()
	if !ok {
		c.close()
	}
	return ok
}

// Serve upgrades the request of an authenticated device and serves the
// connection until it ends. Meanwhile the device may have been removed, or
// another one may have its id. So admit checks that, calls register, and tells
// whether the connection may stay.
func (h *Hub) Serve(w http.ResponseWriter, r *http.Request, userID string, deviceID uint16, admit func(ctx context.Context, register func()) bool) {
	sock, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade has answered
	}
	k := key{userID, deviceID}
	c := &conn{ws: sock, out: make(chan Frame, backlog), done: make(chan struct{})}
	register := func() {
		h.mu.Lock()
		old := h.conns[k]
		h.conns[k] = c
		h.mu.Unlock()
		if old != nil {
			old.close()
		}
	}
	defer func() {
		h.mu.Lock()
		if h.conns[k] == c {
			delete(h.conns, k)
		}
		h.mu.Unlock()
		c.close()
	}()

	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	defer cancel()
	go h.write(c)
	if !admit(ctx, register) {
		return
	}
	h.read(ctx, c, k)
}

// write sends frames and pings. Whatever is still waiting when the connection
// ends was not delivered.
func (h *Hub) write(c *conn) {
	t := time.NewTicker(h.opts.Ping)
	defer t.Stop()
	defer func() {
		c.close()
		for {
			select {
			case f := <-c.out:
				h.undelivered(f)
			default:
				return
			}
		}
	}()
	for {
		select {
		case <-c.done:
			return
		case f := <-c.out:
			_ = c.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err := c.ws.WriteJSON(f); err != nil {
				h.undelivered(f)
				return
			}
		case <-t.C:
			if err := c.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeTimeout)); err != nil {
				return
			}
		}
	}
}

func (h *Hub) undelivered(f Frame) {
	if f.Envelope != nil && h.missed != nil {
		h.missed(f.Envelope)
	}
}

func (h *Hub) read(ctx context.Context, c *conn, k key) {
	c.ws.SetReadLimit(readLimit)
	alive := func() error { return c.ws.SetReadDeadline(time.Now().Add(h.opts.Idle)) }
	_ = alive()
	limit := ratelimit.New(framesPerSecond, frameBurst, 1)
	c.ws.SetPongHandler(func(string) error {
		if !limit.Allow("") {
			return errors.New("too many frames")
		}
		return alive()
	})
	pong := c.ws.PingHandler()
	c.ws.SetPingHandler(func(payload string) error {
		if !limit.Allow("") {
			return errors.New("too many frames")
		}
		_ = alive()
		return pong(payload)
	})
	for {
		var f Frame
		if err := c.ws.ReadJSON(&f); err != nil {
			return
		}
		_ = alive()
		if !limit.Allow("") {
			c.send(errorFrame(wire.Errorf(wire.CodeRateLimited, "too many frames")))
			return
		}
		switch f.Type {
		case "ping":
			c.send(Frame{Type: "pong", V: wire.Version})
		case "pong":
		case "ack":
			if err := h.ack(ctx, k.userID, k.deviceID, f.IDs, f.Gap); err != nil {
				if wire.CodeOf(err) == "" {
					slog.Error("ack over the socket", "error", err)
					err = wire.Errorf(wire.CodeInternalError, "ack failed, try again")
				}
				c.send(errorFrame(err))
			}
		default:
			c.send(errorFrame(wire.Errorf(wire.CodeInvalidPayload, "unknown frame type")))
		}
	}
}

func errorFrame(err error) Frame {
	f := Frame{Type: "error", V: wire.Version, Code: wire.CodeOf(err)}
	f.Message = err.Error()
	return f
}

func (h *Hub) conn(userID string, deviceID uint16) *conn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[key{userID, deviceID}]
}

// Deliver passes a message to the device's connection. It reports false if the
// device has none. True means that the connection took it; if writing fails
// later, missed is called.
func (h *Hub) Deliver(userID string, deviceID uint16, e *wire.Envelope) bool {
	c := h.conn(userID, deviceID)
	return c != nil && c.send(Frame{Type: "message", V: wire.Version, Envelope: e})
}

// DevicesRemoved closes the connections of devices that left the signed list.
func (h *Hub) DevicesRemoved(userID string, devices []uint16) {
	for _, id := range devices {
		if c := h.conn(userID, id); c != nil {
			c.close()
		}
	}
}

// ListChanged tells the connected devices of an account that it has a new
// device list, so that they fetch and check it.
func (h *Hub) ListChanged(userID string, version uint32) {
	h.mu.Lock()
	var to []*conn
	for k, c := range h.conns {
		if k.userID == userID {
			to = append(to, c)
		}
	}
	h.mu.Unlock()
	for _, c := range to {
		c.send(Frame{Type: "account", V: wire.Version, ListVersion: version})
	}
}

// Close ends all connections, for the shutdown of the server.
func (h *Hub) Close() {
	h.mu.Lock()
	var all []*conn
	for _, c := range h.conns {
		all = append(all, c)
	}
	h.mu.Unlock()
	for _, c := range all {
		c.close()
	}
}
