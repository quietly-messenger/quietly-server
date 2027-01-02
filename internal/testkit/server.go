package testkit

import (
	"context"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/home"
	"github.com/quietly-messenger/quietly-server/internal/settings"
)

// Server is a running home server on a scratch database.
type Server struct {
	URL   string
	Pool  *pgxpool.Pool
	Store *db.Store
	Home  *home.Server
	Files string // the attachment directory
	Stop  func() // ends the periodic work
}

// Settings are the defaults with cheap proofs of work and generous limits for
// requests, since all test clients share one address.
func Settings() *settings.Settings {
	return &settings.Settings{
		AuthSkew:            time.Minute,
		PowBits:             4,
		PowWindow:           5 * time.Minute,
		MaxDevices:          5,
		TokenOverlap:        7 * 24 * time.Hour,
		UsernameHold:        30 * 24 * time.Hour,
		MessageTTL:          30 * 24 * time.Hour,
		IntroPowBits:        4,
		IntroPerHour:        120,
		IntroQueueMax:       200,
		ContactPerMinute:    300,
		ContactQueueMax:     5000,
		AttachmentTTL:       45 * 24 * time.Hour,
		AttachmentUploadTTL: 24 * time.Hour,
		AttachmentDayBytes:  2 << 30,
		AttachmentLiveBytes: 5 << 30,
		AttachmentAddrBytes: 2 << 30,
		AttachmentAllBytes:  20 << 30,
		WSPing:              time.Second,
		WSIdle:              3 * time.Second,
		WakePing:            time.Second,
		WakeIdle:            3 * time.Second,
		WakeScan:            50 * time.Millisecond,
		PushInsecureDev:     true,
		RequestsPerMinute:   1_000_000,
		LookupsPerHour:      1_000_000,
	}
}

// Start runs a server with open registration. change may adjust its settings.
func Start(t testing.TB, change func(*settings.Settings)) *Server {
	t.Helper()
	pool := Pool(t)
	cfg := Settings()
	cfg.AttachmentDir = t.TempDir()
	ts := httptest.NewUnstartedServer(nil)
	cfg.Hosts = []string{ts.Listener.Addr().String()}
	if change != nil {
		change(cfg)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := home.New(ctx, cfg, pool)
	if err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv
	ts.Start()
	t.Cleanup(ts.Close)
	t.Cleanup(srv.Close)
	go srv.Run(ctx)
	s := &Server{URL: ts.URL, Pool: pool, Store: db.New(pool), Home: srv, Files: cfg.AttachmentDir, Stop: cancel}
	if err := s.Store.SetRegistrationMode(ctx, "open"); err != nil {
		t.Fatal(err)
	}
	return s
}

// Count runs a counting query.
func (s *Server) Count(t testing.TB, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := s.Pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Exec runs a statement, for instance to let time pass.
func (s *Server) Exec(t testing.TB, sql string, args ...any) {
	t.Helper()
	if _, err := s.Pool.Exec(context.Background(), sql, args...); err != nil {
		t.Fatal(err)
	}
}
