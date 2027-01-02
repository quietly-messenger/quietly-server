package wake

import (
	"context"
	"crypto/sha256"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/ratelimit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

const writeTimeout = 10 * time.Second

// wakePing marks the ping that follows a wake, and the number of the wake comes
// after it. Its pong says that the phone has the wake: a write alone also
// succeeds on a dead connection.
const wakePing = "wake "

// sockets are the wake sockets, at most one per device. The server sends the
// pings here, so that the phone can sleep between them.
type sockets struct {
	ping, idle time.Duration
	confirmed  func(db.DeviceKey, int64)
	upgrader   websocket.Upgrader

	mu    sync.Mutex
	conns map[db.DeviceKey]*socket
}

type socket struct {
	ws    *websocket.Conn
	wakes chan int64 // numbers. One place: a second wake before the first was written takes its place
	done  chan struct{}
	once  sync.Once
}

func (c *socket) close() {
	c.once.Do(func() {
		close(c.done)
		_ = c.ws.Close()
	})
}

func (c *socket) wake(seq int64) {
	for {
		select {
		case c.wakes <- seq:
			return
		default:
		}
		select {
		case <-c.wakes:
		default:
		}
	}
}

func newSockets(ping, idle time.Duration, confirmed func(db.DeviceKey, int64)) *sockets {
	return &sockets{
		ping: ping, idle: idle, confirmed: confirmed, conns: map[db.DeviceKey]*socket{},
		upgrader: websocket.Upgrader{
			ReadBufferSize: 512, WriteBufferSize: 512,
			CheckOrigin: func(r *http.Request) bool { return r.Header.Get("Origin") == "" },
		},
	}
}

// Serve serves GET /v2/wake.
func (s *Service) Serve(w http.ResponseWriter, r *http.Request, token []byte) error {
	hash := sha256.Sum256(token)
	find := func(ctx context.Context) (db.DeviceKey, error) { return s.store.DeviceByWakeHash(ctx, hash[:]) }
	unknown := wire.Errorf(wire.CodeForbidden, "unknown wake token")
	if len(token) != tokenSize {
		return unknown
	}
	k, err := find(r.Context())
	if errors.Is(err, db.ErrNotFound) {
		return unknown
	}
	if err != nil {
		return err
	}
	ws, err := s.sockets.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return nil //nolint:nilerr // Upgrade has answered
	}
	// The token may have been replaced, and a wake may have come, while this
	// connection was not registered yet. It must not push out the connection of
	// another device that has the id now.
	ctx := context.WithoutCancel(r.Context())
	var c *socket
	known := func() bool {
		again, err := find(ctx)
		return err == nil && again == k
	}
	if !func() bool {
		defer s.hold(k.UserID)()
		if !known() {
			return false
		}
		c = s.sockets.add(k, ws)
		return known()
	}() {
		if c != nil {
			s.sockets.remove(k, c)
		}
		_ = ws.Close()
		return nil // the client tries again and gets the answer
	}
	defer s.sockets.remove(k, c)
	go s.sockets.write(c)
	if pending, seq, err := s.store.WakePending(ctx, k, s.now()); err != nil {
		slog.Warn("look for a pending wake", "error", err)
	} else if pending {
		c.wake(seq)
	} else if started, err := s.store.StartRound(ctx, k, s.now()); err != nil {
		slog.Warn("start a round of wakes", "error", err)
	} else if started {
		s.handle(ctx, job{device: k})
	}
	s.sockets.read(c, k)
	return nil
}

func (s *sockets) add(k db.DeviceKey, ws *websocket.Conn) *socket {
	c := &socket{ws: ws, wakes: make(chan int64, 1), done: make(chan struct{})}
	s.mu.Lock()
	old := s.conns[k]
	s.conns[k] = c
	s.mu.Unlock()
	if old != nil {
		old.close()
	}
	return c
}

func (s *sockets) remove(k db.DeviceKey, c *socket) {
	s.mu.Lock()
	if s.conns[k] == c {
		delete(s.conns, k)
	}
	s.mu.Unlock()
	c.close()
}

// wake sends a wake to the device's socket and reports whether it has one.
func (s *sockets) wake(k db.DeviceKey, seq int64) bool {
	s.mu.Lock()
	c := s.conns[k]
	s.mu.Unlock()
	if c == nil {
		return false
	}
	c.wake(seq)
	return true
}

func (s *sockets) drop(k db.DeviceKey) {
	s.mu.Lock()
	c := s.conns[k]
	s.mu.Unlock()
	if c != nil {
		c.close()
	}
}

func (s *sockets) close() {
	s.mu.Lock()
	all := make([]*socket, 0, len(s.conns))
	for _, c := range s.conns {
		all = append(all, c)
	}
	s.mu.Unlock()
	for _, c := range all {
		c.close()
	}
}

func (s *sockets) write(c *socket) {
	defer c.close()
	t := time.NewTicker(s.ping)
	defer t.Stop()
	for {
		var err error
		select {
		case <-c.done:
			return
		case seq := <-c.wakes:
			_ = c.ws.SetWriteDeadline(time.Now().Add(writeTimeout))
			if err = c.ws.WriteMessage(websocket.TextMessage, wakeBody); err == nil {
				err = c.ws.WriteControl(websocket.PingMessage, []byte(wakePing+strconv.FormatInt(seq, 10)), time.Now().Add(writeTimeout))
			}
		case <-t.C:
			err = c.ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(writeTimeout))
		}
		if err != nil {
			return
		}
	}
}

// read waits for the end of the connection. The phone has nothing to say here
// but pongs.
func (s *sockets) read(c *socket, k db.DeviceKey) {
	limit := ratelimit.New(1, 20, 1)
	c.ws.SetReadLimit(125)
	alive := func() error {
		if !limit.Allow("") {
			return errors.New("too many frames")
		}
		return c.ws.SetReadDeadline(time.Now().Add(s.idle))
	}
	_ = alive()
	c.ws.SetPongHandler(func(payload string) error {
		if err := alive(); err != nil {
			return err
		}
		if number, ok := strings.CutPrefix(payload, wakePing); ok {
			if seq, err := strconv.ParseInt(number, 10, 64); err == nil {
				s.confirmed(k, seq)
			}
		}
		return nil
	})
	ping := c.ws.PingHandler()
	c.ws.SetPingHandler(func(payload string) error {
		if err := alive(); err != nil {
			return err
		}
		return ping(payload)
	})
	// Any data frame ends it.
	_, _, _ = c.ws.NextReader()
}
