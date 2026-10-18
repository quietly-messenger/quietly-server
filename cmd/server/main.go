package main

import (
	"context"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/quietly-messenger/quietly-server/internal/account"
	"github.com/quietly-messenger/quietly-server/internal/auth"
	"github.com/quietly-messenger/quietly-server/internal/config"
	"github.com/quietly-messenger/quietly-server/internal/device"
	"github.com/quietly-messenger/quietly-server/internal/message"
	"github.com/quietly-messenger/quietly-server/internal/notify"
	"github.com/quietly-messenger/quietly-server/internal/push"
	"github.com/quietly-messenger/quietly-server/internal/storage"
	"github.com/quietly-messenger/quietly-server/internal/storage/postgres"
	transporthttp "github.com/quietly-messenger/quietly-server/internal/transport/http"
	"github.com/quietly-messenger/quietly-server/internal/transport/tlsconfig"
	"github.com/quietly-messenger/quietly-server/internal/transport/ws"
)

func main() {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("config", "error", err)
		os.Exit(1)
	}
	if cfg.PushAllowInsecureDev {
		slog.Warn("push endpoint validation relaxed — development only", "env", "PUSH_ALLOW_INSECURE_DEV")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pool, err := pgxpool.New(ctx, cfg.DatabaseURL)
	if err != nil {
		slog.Error("database", "error", err)
		os.Exit(1)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		slog.Error("database ping", "error", err)
		os.Exit(1)
	}

	store := postgres.New(pool)
	limits := cfg.Limits

	deviceSvc := device.New(store, limits)
	accountSvc := account.New(store, deviceSvc, limits)
	messageSvc := message.New(store, limits)

	hub := ws.NewHub(ws.Options{
		PingInterval:   time.Duration(limits.WsPingIntervalS) * time.Second,
		IdleTimeout:    time.Duration(limits.WsIdleTimeoutS) * time.Second,
		AllowedOrigins: cfg.WsAllowedOrigins,
	})
	hub.SetAck(func(userID string, deviceID int, id string) error {
		return messageSvc.Ack(context.Background(), userID, deviceID, id)
	})
	dispatcher := push.NewDispatcher(store, cfg.PushAllowInsecureDev)
	hub.SetWake(dispatcher.Enqueue)

	// Message notifications are released at each message's not_before (§15
	// delivery_jitter_ms, TASK-001 B) via a bounded scheduler; on boot, recover
	// notifications still unreleased at the previous shutdown.
	scheduler := notify.New(hub.NotifyMessage, 10000)
	defer scheduler.Close()
	if err := scheduler.Recover(ctx, store); err != nil {
		slog.Error("recover pending notifications", "error", err)
	}

	srv := transporthttp.NewServer(accountSvc, deviceSvc, messageSvc, limits, hub, scheduler.Schedule, cfg.TrustedProxies, cfg.PushAllowInsecureDev)
	nonces := auth.NewNonceCache(time.Duration(limits.AuthSkewMs*2) * time.Millisecond)
	handler := srv.Router(store, time.Duration(limits.AuthSkewMs)*time.Millisecond, nonces)

	addr := netAddr(cfg)
	tlsCfg, err := tlsconfig.FromEnv()
	if err != nil {
		slog.Error("tls", "error", err)
		os.Exit(1)
	}
	// Timeouts bound slowloris and idle-body attacks (audit F-12). The
	// WebSocket handler manages its own per-frame deadlines after hijacking
	// the connection.
	httpServer := &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    32 << 10,
		TLSConfig:         tlsCfg,
	}

	go ttlCleanup(ctx, store, time.Hour, cfg.Limits)

	go func() {
		slog.Info("listening", "addr", addr, "tls", tlsCfg != nil)
		if tlsCfg != nil {
			err = httpServer.ListenAndServeTLS("", "")
		} else {
			slog.Warn("TLS not configured; PROTOCOL.md §1 requires HTTPS — set TLS_CERT_FILE/TLS_KEY_FILE or run behind a TLS terminator")
			err = httpServer.ListenAndServe()
		}
		if err != nil && err != http.ErrServerClosed {
			slog.Error("http", "error", err)
			stop()
		}
	}()

	<-ctx.Done()
	slog.Info("shutting down")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpServer.Shutdown(shutdownCtx)
}

func netAddr(cfg *config.Config) string {
	return cfg.ServerAddress + ":" + strconv.Itoa(cfg.ServerPort)
}

// ttlCleanup periodically deletes expired undelivered messages (§15:
// message_ttl_days), one-time-prekey issuance records that are past their
// §7.2.1 idempotency window, and delivery receipts past their redelivery
// window or retention (§12.16), so no table grows without bound (audit F-02
// residual, TASK-003 B).
func ttlCleanup(ctx context.Context, store *postgres.Store, interval time.Duration, limits config.Limits) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := time.Now()
			n, err := store.DeleteExpiredMessages(ctx, now)
			if err != nil {
				slog.Warn("ttl cleanup", "error", err)
			} else if n > 0 {
				slog.Info("ttl cleanup", "deleted", n)
			}
			// Issuance records only matter for the re-fetch window, so prune
			// with a wide margin.
			pruned, err := store.PrunePreKeyIssuances(ctx, now.Add(-2*device.OTPIdempotencyWindow))
			if err != nil {
				slog.Warn("issuance cleanup", "error", err)
			} else if pruned > 0 {
				slog.Info("issuance cleanup", "deleted", pruned)
			}
			// Receipts: serve-again only inside the redelivery window, and
			// never longer than retention even if the client keeps fetching.
			swept, err := store.DeleteStaleReceipts(ctx,
				now.Add(-time.Duration(limits.ReceiptRedeliveryS)*time.Second),
				now.Add(-time.Duration(limits.ReceiptRetentionDays)*24*time.Hour))
			if err != nil {
				slog.Warn("receipt cleanup", "error", err)
			} else if swept > 0 {
				slog.Info("receipt cleanup", "deleted", swept)
			}
			// Expired username holds have no further effect: registration
			// treats them as absent, and pruning keeps the table small
			// (§12.17).
			if holds, err := store.PruneUsernameHolds(ctx, now); err != nil {
				slog.Warn("username hold cleanup", "error", err)
			} else if holds > 0 {
				slog.Info("username hold cleanup", "deleted", holds)
			}
		}
	}
}

var _ storage.Store = (*postgres.Store)(nil)
