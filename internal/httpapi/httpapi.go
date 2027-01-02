// Package httpapi maps the v2 HTTP interface (api/v2/PROTOCOL.md §14.2) to the
// services. Handlers parse, call one service method and answer.
package httpapi

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/quietly-messenger/quietly-server/internal/blobs"
	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/linkbox"
	"github.com/quietly-messenger/quietly-server/internal/live"
	"github.com/quietly-messenger/quietly-server/internal/mailbox"
	"github.com/quietly-messenger/quietly-server/internal/ratelimit"
	"github.com/quietly-messenger/quietly-server/internal/registry"
	"github.com/quietly-messenger/quietly-server/internal/reqauth"
	"github.com/quietly-messenger/quietly-server/internal/wake"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// maxBody bounds a JSON request body. The largest legitimate one is a
// registration or restore with its manifest, about 90 KB.
const maxBody = 256 << 10

// trackedAddresses is how many source addresses the limiters remember.
const trackedAddresses = 50_000

// partsPerMinute bounds uploads of attachment parts per source address. What
// matters for them is the limit by bytes (§10.2); this one only keeps repeats
// of small last parts from costing more than they should.
const partsPerMinute = 1200

// linksPerHour bounds new link mailboxes per source address (§14.2).
const linksPerHour = 20

// Options are the limits and public parameters of the HTTP layer.
type Options struct {
	TrustedProxies    []netip.Prefix
	RequestsPerMinute int
	LookupsPerHour    int
	Limits            wire.Limits
}

// Services are the parts of the server that the routes lead to.
type Services struct {
	Auth     *reqauth.Auth
	Registry *registry.Service
	Mailbox  *mailbox.Service
	Hub      *live.Hub
	Blobs    *blobs.Service
	Wake     *wake.Service
	Mode     func(context.Context) (registry.Mode, error)
}

// API serves /v2.
type API struct {
	opts     Options
	auth     *reqauth.Auth
	registry *registry.Service
	mailbox  *mailbox.Service
	hub      *live.Hub
	blobs    *blobs.Service
	wake     *wake.Service
	link     *linkbox.Store
	mode     func(context.Context) (registry.Mode, error)
	requests *ratelimit.Addresses
	lookups  *ratelimit.Addresses
	links    *ratelimit.Addresses
	parts    *ratelimit.Addresses
	large    counter
}

// New builds the API.
func New(opts Options, s Services) *API {
	return &API{
		opts: opts, auth: s.Auth, registry: s.Registry, mailbox: s.Mailbox, hub: s.Hub, blobs: s.Blobs, wake: s.Wake, mode: s.Mode, link: linkbox.New(),
		requests: ratelimit.NewAddresses(float64(opts.RequestsPerMinute)/60, opts.RequestsPerMinute, trackedAddresses),
		lookups:  ratelimit.NewAddresses(float64(opts.LookupsPerHour)/3600, opts.LookupsPerHour, trackedAddresses),
		links:    ratelimit.NewAddresses(linksPerHour/3600.0, linksPerHour, trackedAddresses),
		parts:    ratelimit.NewAddresses(partsPerMinute/60.0, partsPerMinute, trackedAddresses),
	}
}

// Register mounts the routes on r.
func (a *API) Register(r chi.Router) {
	r.Route("/v2", func(r chi.Router) {
		r.NotFound(a.limit(a.requests)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			wire.WriteError(w, wire.Errorf(wire.CodeNotFound, "no such endpoint"))
		})).ServeHTTP)
		r.MethodNotAllowed(a.limit(a.requests)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			wire.WriteError(w, wire.Errorf(wire.CodeNotFound, "no such endpoint for this method"))
		})).ServeHTTP)
		// Parts do not count as ordinary requests, so that a large file does not
		// block the sender's messages (§10.2).
		r.With(a.limit(a.parts)).Put("/attachments/parts/{n}", a.putPart)
		r.Group(a.routes)
	})
}

// routes are the endpoints under the ordinary request limit.
func (a *API) routes(r chi.Router) {
	r.Use(a.limit(a.requests))

	r.Get("/server", a.serverInfo)

	// The key that signs these is in the body (§14.1).
	r.Post("/accounts", a.createAccount)
	r.Post("/account/restore", a.restore)
	r.Post("/account/reset", a.reset)

	// First contact. A signature here would tell the server who looks for
	// whom.
	r.Get("/users/{username}", a.userByName)
	r.Get("/identity/{user_id}", a.userByID)
	r.Get("/identity/{user_id}/devices/{device_id}/bundle", a.bundle)

	r.Put("/device-list", device(a, a.registry.PutDeviceList))
	r.Put("/devices/self/prekeys", device(a, a.registry.PutPrekeys))
	r.Put("/account/intro-token", device(a, a.registry.PutIntroToken))
	r.Put("/account/contact-token", device(a, a.registry.PutContactToken))
	r.Delete("/account", device(a, a.registry.Delete))
	r.Get("/account/state", a.accountState)

	// A signature here would name the sender; the delivery token counts
	// instead (§11).
	r.Post("/messages", a.submitMessage)
	r.Get("/messages", a.fetchMessages)
	r.Post("/messages/ack", device(a, func(ctx context.Context, c *reqauth.Caller, in *wire.AckMessages) error {
		return a.mailbox.Ack(ctx, c.UserID, c.DeviceID, in.IDs, in.Gap)
	}))
	r.Get("/ws", a.websocket)

	r.Put("/devices/self/wake", device(a, func(ctx context.Context, c *reqauth.Caller, in *wire.PutWake) error {
		return a.wake.PutWake(ctx, db.DeviceKey{UserID: c.UserID, DeviceID: c.DeviceID}, in.Hash)
	}))
	r.Put("/devices/self/push", a.putPush)
	r.Get("/wake", a.wakeSocket)

	// The unguessable id of the mailbox is all it takes (§14.2).
	r.Put("/link/{field}", a.putLink)
	r.Get("/link/{field}", a.getLink)
	r.Delete("/link", a.deleteLink)

	// Not signed either, for the same reason as messages (§10.2).
	r.Post("/attachments", a.createAttachment)
	r.Get("/attachments", a.getAttachment)
	r.Delete("/attachments", a.deleteAttachment)
	r.Get("/attachments/parts", a.attachmentParts)
	r.Post("/attachments/complete", a.completeAttachment)
}

// fail answers with err. What is not a protocol error goes to the log, without
// anything from the request.
func (a *API) fail(w http.ResponseWriter, r *http.Request, err error) {
	if wire.CodeOf(err) == "" && !errors.Is(err, context.Canceled) {
		slog.Error("request failed", "route", chi.RouteContext(r.Context()).RoutePattern(), "error", err)
	}
	// The history of account keys makes this answer as large as a lookup, and
	// like a lookup it goes to anybody who knows the user id.
	var e *wire.Error
	if errors.As(err, &e) && e.DeletedUser != "" {
		if !a.allowLookup(w, r, "deleted") {
			return
		}
		deleted, err := a.auth.Deletion(r.Context(), e.DeletedUser)
		if err == nil {
			// For the client that deleted the account this is a success.
			err = a.registry.Settle(r.Context(), e.DeletedUser)
		}
		if err != nil {
			a.fail(w, r, err)
			return
		}
		a.answer(w, r, e.Code.Status(), e.Body(deleted))
		return
	}
	wire.WriteError(w, err)
}

// answer writes an answer that may be large. Somebody who reads slowly keeps it
// in memory for a while, so there are only a few at a time for one address.
func (a *API) answer(w http.ResponseWriter, r *http.Request, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	if len(b) > largeAnswer {
		key := a.sourceKey(r)
		if !a.large.enter(key) {
			wire.WriteError(w, wire.RateLimited(10*time.Second, "too many large answers at once"))
			return
		}
		defer a.large.leave(key)
	}
	wire.WriteEncoded(w, status, b)
}

const (
	largeAnswer = 256 << 10
	largeAtOnce = 8 // per source address
)

// counter counts what is in progress per key.
type counter struct {
	mu sync.Mutex
	n  map[string]int
}

func (c *counter) enter(key string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[key] >= largeAtOnce {
		return false
	}
	if c.n == nil {
		c.n = map[string]int{}
	}
	c.n[key]++
	return true
}

func (c *counter) leave(key string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n[key]--
	if c.n[key] == 0 {
		delete(c.n, key)
	}
}

// decode parses a JSON body and checks its version.
func decode(body []byte, dst wire.Versioned) error {
	if err := json.Unmarshal(body, dst); err != nil {
		return wire.Errorf(wire.CodeInvalidPayload, "invalid JSON body")
	}
	if dst.ProtocolVersion() != wire.Version {
		return wire.Errorf(wire.CodeVersionMismatch, "unsupported protocol version")
	}
	return nil
}

// device wraps a write that a device of the current list signs and that
// answers 204.
func device[T any, P interface {
	*T
	wire.Versioned
}](a *API, fn func(context.Context, *reqauth.Caller, P) error) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, q, err := a.auth.Authenticate(w, r, maxBody)
		if err != nil {
			a.fail(w, r, err)
			return
		}
		defer c.Release()
		in := P(new(T))
		if err = decode(q.Body(), in); err == nil {
			err = fn(r.Context(), c, in)
		}
		if err != nil {
			a.fail(w, r, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}
}

// selfSigned reads a request whose signing key is in its own body. The service
// verifies the signature once it has taken the key from there.
func (a *API) selfSigned(w http.ResponseWriter, r *http.Request, dst wire.Versioned) (*reqauth.Request, error) {
	q, err := a.auth.Read(r)
	if err != nil {
		return nil, err
	}
	if err := q.ReadBody(w, r, maxBody); err != nil {
		return nil, err
	}
	return q, decode(q.Body(), dst)
}

func (a *API) serverInfo(w http.ResponseWriter, r *http.Request) {
	mode, err := a.mode(r.Context())
	if err != nil {
		a.fail(w, r, err)
		return
	}
	params, err := a.registry.PowParams()
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusOK, &wire.ServerInfo{
		V: wire.Version, Suites: []uint16{wire.Suite}, Registration: string(mode),
		Pow: *params, Limits: a.opts.Limits, ServerTime: time.Now().UnixMilli(),
		VAPIDKey: a.wake.PushKey(),
	})
}

func (a *API) createAccount(w http.ResponseWriter, r *http.Request) {
	var in wire.CreateAccount
	q, err := a.selfSigned(w, r, &in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := a.registry.Create(r.Context(), q, &in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusCreated, out)
}

func (a *API) restore(w http.ResponseWriter, r *http.Request) {
	var in wire.Restore
	q, err := a.selfSigned(w, r, &in)
	if err == nil {
		err = a.registry.Restore(r.Context(), q, &in)
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) reset(w http.ResponseWriter, r *http.Request) {
	var in wire.Reset
	q, err := a.selfSigned(w, r, &in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := a.registry.Reset(r.Context(), q, &in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusOK, out)
}

// allowLookup meters one kind of first-contact lookup per source address.
func (a *API) allowLookup(w http.ResponseWriter, r *http.Request, kind string) bool {
	if a.lookups.Allow(kind+":", a.sourceKey(r)) {
		return true
	}
	wire.WriteError(w, wire.RateLimited(time.Hour/time.Duration(a.opts.LookupsPerHour), "too many lookups"))
	return false
}

func (a *API) userByName(w http.ResponseWriter, r *http.Request) {
	if !a.allowLookup(w, r, "username") {
		return
	}
	out, err := a.registry.IdentityByUsername(r.Context(), chi.URLParam(r, "username"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.answer(w, r, http.StatusOK, out)
}

func (a *API) userByID(w http.ResponseWriter, r *http.Request) {
	if !a.allowLookup(w, r, "identity") {
		return
	}
	out, err := a.registry.IdentityByID(r.Context(), chi.URLParam(r, "user_id"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.answer(w, r, http.StatusOK, out)
}

func (a *API) bundle(w http.ResponseWriter, r *http.Request) {
	if !a.allowLookup(w, r, "bundle") {
		return
	}
	id, err := wire.ParseDeviceID(chi.URLParam(r, "device_id"))
	if err != nil {
		a.fail(w, r, wire.Errorf(wire.CodeDeviceUnknown, "device unknown"))
		return
	}
	out, err := a.registry.Bundle(r.Context(), chi.URLParam(r, "user_id"), id)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusOK, out)
}

func (a *API) accountState(w http.ResponseWriter, r *http.Request) {
	c, _, err := a.auth.Authenticate(w, r, maxBody)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	defer c.Release()
	var start uint64
	if v := r.URL.Query().Get("start"); v != "" {
		if start, err = strconv.ParseUint(v, 10, 64); err != nil || start > math.MaxInt64 {
			a.fail(w, r, wire.Errorf(wire.CodeInvalidPayload, "start must be a positive number"))
			return
		}
	}
	out, err := a.registry.State(r.Context(), c, start)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusOK, out)
}

// limit meters requests per source address.
func (a *API) limit(l *ratelimit.Addresses) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !l.Allow("", a.sourceKey(r)) {
				wire.WriteError(w, wire.RateLimited(time.Minute, "too many requests"))
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// sourceKey is the key under which a client's address is metered: the IPv4
// address, or the /64 of an IPv6 address.
func (a *API) sourceKey(r *http.Request) string {
	return ratelimit.AddressKey(a.clientIP(r))
}

// clientIP returns the address of the client. X-Forwarded-For counts only when
// the peer is a configured proxy; it is then read from the right, past further
// trusted proxies, because everything to the left of the first untrusted
// address was written by the client itself (audit F-23).
func (a *API) clientIP(r *http.Request) string {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	peer := ap.Addr().Unmap()
	if !a.trusted(peer) {
		return peer.String()
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		ip, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if ip = ip.Unmap(); !a.trusted(ip) {
			return ip.String()
		}
	}
	return peer.String()
}

func (a *API) trusted(ip netip.Addr) bool {
	for _, p := range a.opts.TrustedProxies {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
