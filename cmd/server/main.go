// Command server is the Quietly home server. "server admin ..." runs the
// operator's commands instead.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/quietly-messenger/quietly-server/internal/admincmd"
	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/home"
	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/transport/tlsconfig"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	if len(os.Args) > 1 {
		err = command(ctx, os.Args[1:])
	} else {
		err = serve(ctx)
	}
	if err != nil {
		if !errors.Is(err, admincmd.ErrUsage) {
			fmt.Fprintln(os.Stderr, "error:", err)
		}
		stop()
		os.Exit(1) //nolint:gocritic // stop was called
	}
}

// command runs "admin ...". It needs only the database.
func command(ctx context.Context, args []string) error {
	if args[0] != "admin" {
		return fmt.Errorf("unknown command %q; run without arguments to start the server", args[0])
	}
	url := os.Getenv("DATABASE_URL")
	if url == "" {
		return errors.New("DATABASE_URL not set")
	}
	pool, err := connect(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	cmd := &admincmd.Command{Store: db.New(pool), Stdout: os.Stdout, Stderr: os.Stderr, Host: settings.PublicHost()}
	return cmd.Run(ctx, args[1:])
}

func connect(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	// The default is four on a small machine. Waiting requests would block each
	// other soon. pool_max_conns in the URL still wins if it is higher.
	cfg.MaxConns = max(cfg.MaxConns, 16)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("database: %w", err)
	}
	return pool, nil
}

func serve(ctx context.Context) error {
	cfg, err := settings.Load()
	if err != nil {
		return err
	}
	slog.SetLogLoggerLevel(cfg.LogLevel)

	pool, err := connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer pool.Close()
	srv, err := home.New(ctx, cfg, pool)
	if err != nil {
		return err
	}

	tlsCfg, err := tlsconfig.FromEnv()
	if err != nil {
		return fmt.Errorf("tls: %w", err)
	}
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() { srv.Run(ctx) })
	defer wg.Wait() // before the pool closes
	defer cancel()
	defer srv.Close()
	return listen(ctx, cfg.Addr, srv, tlsCfg)
}

// noAddresses takes what net/http logs, and removes the client's address: when
// somebody used the server, and from where, is not written down.
type noAddresses struct{}

var clientAddress = regexp.MustCompile(`(\d{1,3}(\.\d{1,3}){3}|\[[0-9A-Fa-f:.]+(%[^\]]*)?\]):\d+`)

func (noAddresses) Write(p []byte) (int, error) {
	msg := strings.TrimSpace(clientAddress.ReplaceAllString(string(p), "a client"))
	// Scanners and lost connections cause most of these.
	if strings.Contains(msg, "TLS handshake error") {
		slog.Debug(msg)
	} else {
		slog.Warn(msg)
	}
	return len(p), nil
}

// listen serves until ctx ends. The timeouts bound slow and idle clients;
// WebSocket handlers manage their own deadlines once they took the connection
// over, and attachments extend theirs while data moves.
func listen(ctx context.Context, addr string, h http.Handler, tlsCfg *tls.Config) error {
	srv := &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		TLSConfig:         tlsCfg,
		ErrorLog:          log.New(noAddresses{}, "", 0),
	}
	done := make(chan error, 1)
	go func() {
		slog.Info("listening", "addr", addr, "tls", tlsCfg != nil)
		if tlsCfg != nil {
			done <- srv.ListenAndServeTLS("", "")
			return
		}
		slog.Warn("no TLS: clients need HTTPS, so put a TLS terminator in front or set TLS_CERT_FILE and TLS_KEY_FILE")
		done <- srv.ListenAndServe()
	}()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	slog.Info("shutting down")
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	return srv.Shutdown(shutdown)
}
