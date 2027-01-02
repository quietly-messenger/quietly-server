// Package home puts the parts of the home server together. The binary and the
// end-to-end tests build it the same way.
package home

import (
	"context"
	"crypto/rand"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/httpapi"
	"github.com/quietly-messenger/quietly-server/internal/live"
	"github.com/quietly-messenger/quietly-server/internal/mailbox"
	"github.com/quietly-messenger/quietly-server/internal/registry"
	"github.com/quietly-messenger/quietly-server/internal/reqauth"
	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Server is a home server without its listener.
type Server struct {
	// Router serves /v2. Other routes may be added before it is used.
	Router chi.Router
	store  *db.Store
	hub    *live.Hub
}

// New builds a server on a migrated database.
func New(ctx context.Context, cfg *settings.Settings, pool *pgxpool.Pool) (*Server, error) {
	store := db.New(pool)
	candidate := make([]byte, 32)
	_, _ = rand.Read(candidate) // never fails (crypto/rand)
	secret, err := store.PowSecret(ctx, candidate)
	if err != nil {
		return nil, fmt.Errorf("read the server secret (are the migrations applied?): %w", err)
	}

	// The mailbox announces messages to the hub, and the hub acknowledges them
	// at the mailbox.
	var box *mailbox.Service
	hub := live.New(live.Options{Ping: cfg.WSPing, Idle: cfg.WSIdle},
		func(ctx context.Context, userID string, deviceID uint16, ids []string, gap int64) error {
			return box.Ack(ctx, userID, deviceID, ids, gap)
		}, nil)
	box = mailbox.New(store, mailbox.Config{
		TTL:              cfg.MessageTTL,
		MaxJitter:        cfg.DeliveryJitter,
		IntroPowBits:     cfg.IntroPowBits,
		IntroPerHour:     cfg.IntroPerHour,
		IntroQueueMax:    cfg.IntroQueueMax,
		ContactPerMinute: cfg.ContactPerMinute,
		ContactQueueMax:  cfg.ContactQueueMax,
	}, func(userID string, deviceID uint16, e *wire.Envelope) { hub.Deliver(userID, deviceID, e) })

	auth := reqauth.New(store, cfg.Hosts, cfg.AuthSkew)
	reg := registry.New(store, auth, registry.Config{
		PowSecret:    secret,
		PowBits:      cfg.PowBits,
		PowWindow:    cfg.PowWindow,
		MaxDevices:   cfg.MaxDevices,
		TokenOverlap: cfg.TokenOverlap,
		UsernameHold: cfg.UsernameHold,
	}, hub)
	api := httpapi.New(httpapi.Options{
		TrustedProxies:    cfg.TrustedProxies,
		RequestsPerMinute: cfg.RequestsPerMinute,
		LookupsPerHour:    cfg.LookupsPerHour,
		Limits: wire.Limits{
			MaxDevices:       cfg.MaxDevices,
			TokenOverlapDays: int(cfg.TokenOverlap / (24 * time.Hour)),
			MessageTTLDays:   int(cfg.MessageTTL / (24 * time.Hour)),
			IntroPowBits:     cfg.IntroPowBits,
		},
	}, httpapi.Services{
		Auth: auth, Registry: reg, Mailbox: box, Hub: hub,
		Mode: func(ctx context.Context) (registry.Mode, error) { return registry.CurrentMode(ctx, store) },
	})

	s := &Server{Router: chi.NewRouter(), store: store, hub: hub}
	api.Register(s.Router)
	return s, nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.Router.ServeHTTP(w, r) }

// Close ends the WebSocket connections, which an HTTP shutdown does not do.
func (s *Server) Close() { s.hub.Close() }

// Run does the periodic work until ctx ends.
func (s *Server) Run(ctx context.Context) {
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := s.store.Cleanup(ctx, time.Now()); err != nil && ctx.Err() == nil {
			slog.Warn("cleanup", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
