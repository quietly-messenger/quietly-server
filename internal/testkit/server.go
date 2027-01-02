package testkit

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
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

	cfg     *settings.Settings
	current atomic.Pointer[home.Server] // serves the requests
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
		JournalKeep:         90 * 24 * time.Hour,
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
	cfg.JournalFile = filepath.Join(t.TempDir(), "journal")
	ts := httptest.NewUnstartedServer(nil)
	cfg.Hosts = []string{ts.Listener.Addr().String()}
	if change != nil {
		change(cfg)
	}
	s := &Server{Pool: pool, Store: db.New(pool), Files: cfg.AttachmentDir, cfg: cfg}
	if err := s.Restart(t); err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.current.Load().ServeHTTP(w, r) })
	ts.Start()
	t.Cleanup(func() {
		s.Stop()
		s.Home.Close()
	})
	t.Cleanup(ts.Close)
	s.URL = ts.URL
	if err := s.Store.SetRegistrationMode(t.Context(), "open"); err != nil {
		t.Fatal(err)
	}
	return s
}

// Restart stops the server and starts another one on the same database and
// files. If that fails, no server runs.
func (s *Server) Restart(t testing.TB) error {
	t.Helper()
	if s.Home != nil {
		s.Stop()
		s.Home.Close()
	}
	srv, err := home.New(t.Context(), s.cfg, s.Pool)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Run(ctx); close(done) }()
	s.Home, s.Stop = srv, func() { cancel(); <-done }
	s.current.Store(srv)
	return nil
}

// Journal is the path of the journal.
func (s *Server) Journal() string { return s.cfg.JournalFile }

// SetJournal makes the next start use another journal, or none with "".
func (s *Server) SetJournal(path string) { s.cfg.JournalFile = path }

// Backup copies the whole database, and the function that it returns puts that
// copy back in place of what is there then.
func (s *Server) Backup(t testing.TB) (restore func()) {
	t.Helper()
	var tables []string
	rows, err := s.Pool.Query(t.Context(), `SELECT tablename FROM pg_tables WHERE schemaname = current_schema() AND tablename NOT LIKE 'backup%'`)
	if err == nil {
		tables, err = pgx.CollectRows(rows, pgx.RowTo[string])
	}
	if err != nil {
		t.Fatal(err)
	}
	name := "backup_" + hex.EncodeToString(Random(4)) + "_"
	for _, table := range tables {
		s.Exec(t, `CREATE TABLE `+name+table+` AS TABLE `+table)
	}
	return func() {
		t.Helper()
		s.Exec(t, `TRUNCATE `+strings.Join(tables, ", "))
		// The foreign keys ask for an order that the names do not tell.
		left := tables
		for len(left) > 0 {
			var failed []string
			for _, table := range left {
				if _, err := s.Pool.Exec(t.Context(), `INSERT INTO `+table+` OVERRIDING SYSTEM VALUE TABLE `+name+table); err != nil {
					failed = append(failed, table)
				}
			}
			if len(failed) == len(left) {
				t.Fatalf("cannot restore %v", failed)
			}
			left = failed
		}
	}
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
