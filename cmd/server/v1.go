package main

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/quietly-messenger/quietly-server/internal/account"
	"github.com/quietly-messenger/quietly-server/internal/auth"
	"github.com/quietly-messenger/quietly-server/internal/config"
	"github.com/quietly-messenger/quietly-server/internal/device"
	"github.com/quietly-messenger/quietly-server/internal/message"
	"github.com/quietly-messenger/quietly-server/internal/notify"
	"github.com/quietly-messenger/quietly-server/internal/push"
	"github.com/quietly-messenger/quietly-server/internal/storage/postgres"
	transporthttp "github.com/quietly-messenger/quietly-server/internal/transport/http"
	"github.com/quietly-messenger/quietly-server/internal/transport/ws"
)

// v1Handler wires protocol v1 as it was. It exists for client development
// against v1 messages until v2 has replaced them, and goes away with the v1
// packages. settings.Load has made sure that the server listens on loopback.
func v1Handler(ctx context.Context, pool *pgxpool.Pool) (http.Handler, func(), error) {
	limits := config.LoadLimits()
	insecurePush := true // a local push distributor speaks plain HTTP
	store := postgres.New(pool)
	devices := device.New(store, limits)
	accounts := account.New(store, devices, limits)
	messages := message.New(store, limits)

	hub := ws.NewHub(ws.Options{
		PingInterval: time.Duration(limits.WsPingIntervalS) * time.Second,
		IdleTimeout:  time.Duration(limits.WsIdleTimeoutS) * time.Second,
	})
	hub.SetAck(func(userID string, deviceID int, id string) error {
		return messages.Ack(context.Background(), userID, deviceID, id)
	})
	hub.SetWake(push.NewDispatcher(store, insecurePush).Enqueue)
	scheduler := notify.New(hub.NotifyMessage, 10000)
	if err := scheduler.Recover(ctx, store); err != nil {
		slog.Error("recover pending v1 notifications", "error", err)
	}
	srv := transporthttp.NewServer(accounts, devices, messages, limits, hub, scheduler.Schedule, nil, insecurePush)
	skew := time.Duration(limits.AuthSkewMs) * time.Millisecond
	return srv.Router(store, skew, auth.NewNonceCache(2*skew)), scheduler.Close, nil
}
