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

	auth := reqauth.New(store, cfg.Hosts, cfg.AuthSkew)
	reg := registry.New(store, auth, registry.Config{
		PowSecret:    secret,
		PowBits:      cfg.PowBits,
		PowWindow:    cfg.PowWindow,
		MaxDevices:   cfg.MaxDevices,
		TokenOverlap: cfg.TokenOverlap,
		UsernameHold: cfg.UsernameHold,
	}, nil)
	api := httpapi.New(httpapi.Options{
		TrustedProxies:    cfg.TrustedProxies,
		RequestsPerMinute: cfg.RequestsPerMinute,
		LookupsPerHour:    cfg.LookupsPerHour,
		Limits: wire.Limits{
			MaxDevices:       cfg.MaxDevices,
			TokenOverlapDays: int(cfg.TokenOverlap / (24 * time.Hour)),
		},
	}, auth, reg, func(ctx context.Context) (registry.Mode, error) { return registry.CurrentMode(ctx, store) })

	s := &Server{Router: chi.NewRouter(), store: store}
	api.Register(s.Router)
	return s, nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.Router.ServeHTTP(w, r) }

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
