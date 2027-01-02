// Package home puts the parts of the home server together. The binary and the
// end-to-end tests build it the same way.
package home

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/quietly-messenger/quietly-crypto/attachment"

	"github.com/quietly-messenger/quietly-server/internal/blobs"
	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/httpapi"
	"github.com/quietly-messenger/quietly-server/internal/journal"
	"github.com/quietly-messenger/quietly-server/internal/live"
	"github.com/quietly-messenger/quietly-server/internal/mailbox"
	"github.com/quietly-messenger/quietly-server/internal/registry"
	"github.com/quietly-messenger/quietly-server/internal/reqauth"
	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/wake"
	"github.com/quietly-messenger/quietly-server/internal/webpush"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Server is a home server without its listener.
type Server struct {
	// Router serves /v2. Other routes may be added before it is used.
	Router  chi.Router
	store   *db.Store
	hub     *live.Hub
	blobs   *blobs.Service
	waker   *wake.Service
	journal *journal.Journal // nil without one
	keep    time.Duration
}

// maxOpenUploads is how many uploads for one recipient may be unfinished at a
// time. The specification asks for a limit and names no number.
const maxOpenUploads = 40

// New builds a server on a migrated database.
func New(ctx context.Context, cfg *settings.Settings, pool *pgxpool.Pool) (*Server, error) {
	store := db.New(pool)
	candidate := make([]byte, 32)
	_, _ = rand.Read(candidate) // never fails (crypto/rand)
	secret, err := store.PowSecret(ctx, candidate)
	if err != nil {
		return nil, fmt.Errorf("read the server secret (are the migrations applied?): %w", err)
	}

	pushKey, err := webpush.NewKey()
	if err == nil {
		pushKey, err = store.PushKey(ctx, pushKey)
	}
	if err != nil {
		return nil, fmt.Errorf("read the push key: %w", err)
	}
	sender, err := webpush.NewSender(pushKey, "https://"+cfg.Hosts[0], cfg.PushInsecureDev)
	if err != nil {
		return nil, err
	}
	auth := reqauth.New(store, cfg.Hosts, cfg.AuthSkew)
	waker := wake.New(store, sender, wake.Options{
		Ping: cfg.WakePing, Idle: cfg.WakeIdle, AllowInsecureDev: cfg.PushInsecureDev, Scan: cfg.WakeScan,
		Hold: auth.Shared,
	})
	arrived := func(e *wire.Envelope) {
		if !e.Quiet {
			waker.Arrived(e.Recipient.UserID, e.Recipient.DeviceID)
		}
	}

	// The mailbox announces messages to the hub, and the hub acknowledges them
	// at the mailbox. What no connection takes wakes the device.
	var box *mailbox.Service
	hub := live.New(live.Options{Ping: cfg.WSPing, Idle: cfg.WSIdle},
		func(ctx context.Context, userID string, deviceID uint16, ids []string, gap int64) error {
			return box.Ack(ctx, userID, deviceID, ids, gap)
		}, arrived)
	box = mailbox.New(store, mailbox.Config{
		TTL:              cfg.MessageTTL,
		MaxJitter:        cfg.DeliveryJitter,
		IntroPowBits:     cfg.IntroPowBits,
		IntroPerHour:     cfg.IntroPerHour,
		IntroQueueMax:    cfg.IntroQueueMax,
		ContactPerMinute: cfg.ContactPerMinute,
		ContactQueueMax:  cfg.ContactQueueMax,
		WakeGrace:        wake.Grace,
		IntroWakePause:   wake.IntroPause,
	}, func(userID string, deviceID uint16, e *wire.Envelope) {
		if !hub.Deliver(userID, deviceID, e) {
			arrived(e)
		}
	})

	files, err := blobs.New(ctx, store, blobs.Config{
		Dir:           cfg.AttachmentDir,
		TTL:           cfg.AttachmentTTL,
		UnfinishedTTL: cfg.AttachmentUploadTTL,
		MaxOpen:       maxOpenUploads,
		DayBytes:      cfg.AttachmentDayBytes,
		StoredBytes:   cfg.AttachmentLiveBytes,
		AddrDayBytes:  cfg.AttachmentAddrBytes,
		TotalBytes:    cfg.AttachmentAllBytes,
	}, box.CheckContact)
	if err != nil {
		return nil, err
	}

	reg := registry.New(store, auth, registry.Config{
		PowSecret:    secret,
		PowBits:      cfg.PowBits,
		PowWindow:    cfg.PowWindow,
		MaxDevices:   cfg.MaxDevices,
		TokenOverlap: cfg.TokenOverlap,
		UsernameHold: cfg.UsernameHold,
	}, connections{hub, waker})
	s := &Server{Router: chi.NewRouter(), store: store, hub: hub, blobs: files, waker: waker, keep: cfg.JournalKeep}
	if cfg.JournalFile != "" {
		if s.journal, err = journal.Open(ctx, store, cfg.JournalFile, reg.Replay); err != nil {
			return nil, fmt.Errorf("journal: %w", err)
		}
		reg.UseJournal(s.journal)
	} else {
		if err := journal.Without(ctx, store); err != nil {
			return nil, fmt.Errorf("journal: %w", err)
		}
		slog.Warn("no journal of account changes (JOURNAL_FILE=off): after a restored backup, accounts can be lost")
	}
	api := httpapi.New(httpapi.Options{
		TrustedProxies:    cfg.TrustedProxies,
		RequestsPerMinute: cfg.RequestsPerMinute,
		LookupsPerHour:    cfg.LookupsPerHour,
		Limits: wire.Limits{
			MaxDevices:       cfg.MaxDevices,
			TokenOverlapDays: int(cfg.TokenOverlap / (24 * time.Hour)),
			MessageTTLDays:   int(cfg.MessageTTL / (24 * time.Hour)),
			IntroPowBits:     cfg.IntroPowBits,
			AttMaxBytes:      attachment.MaxObjectSize,
			AttPartBytes:     attachment.PartSize,
			AttTTLDays:       int(cfg.AttachmentTTL / (24 * time.Hour)),
		},
	}, httpapi.Services{
		Auth: auth, Registry: reg, Mailbox: box, Hub: hub, Blobs: files, Wake: waker,
		Mode: func(ctx context.Context) (registry.Mode, error) { return registry.CurrentMode(ctx, store) },
	})

	api.Register(s.Router)
	return s, nil
}

// ServeHTTP implements http.Handler.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.Router.ServeHTTP(w, r) }

// Close ends the WebSocket connections, which an HTTP shutdown does not do, and
// closes the journal. There may be no requests any more.
func (s *Server) Close() {
	s.hub.Close()
	s.waker.Close()
	if s.journal != nil {
		s.journal.Close()
	}
}

// connections passes changes of an account on to both kinds of sockets.
type connections struct {
	*live.Hub
	waker *wake.Service
}

// DevicesRemoved implements registry.Events.
func (c connections) DevicesRemoved(userID string, devices []uint16) {
	c.Hub.DevicesRemoved(userID, devices)
	for _, id := range devices {
		c.waker.Drop(userID, id)
	}
}

// Run does the work in the background until ctx ends, and returns when it has
// stopped.
func (s *Server) Run(ctx context.Context) {
	var wg sync.WaitGroup
	defer wg.Wait()
	wg.Go(func() { s.waker.Run(ctx) })
	if err := s.blobs.Sweep(ctx); err != nil && ctx.Err() == nil {
		slog.Warn("remove stray attachment files", "error", err)
	}
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		if err := s.Tidy(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("cleanup", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Tidy removes what has expired.
func (s *Server) Tidy(ctx context.Context) error {
	err := errors.Join(s.store.Cleanup(ctx, time.Now()), s.blobs.Cleanup(ctx))
	if s.journal != nil {
		// Flush writes what a request could not, if nobody has come since.
		err = errors.Join(err, s.journal.Flush(ctx), s.journal.Prune(time.Now(), s.keep))
	}
	return err
}
