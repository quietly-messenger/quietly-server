package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// readBody reads the body of a request that is not signed.
func readBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, wire.Errorf(wire.CodePayloadTooLarge, "request body too large")
		}
		return nil, wire.Errorf(wire.CodeInvalidPayload, "could not read the request body")
	}
	return b, nil
}

func readJSON(w http.ResponseWriter, r *http.Request, dst wire.Versioned) error {
	b, err := readBody(w, r, maxBody)
	if err != nil {
		return err
	}
	return decode(b, dst)
}

// deliveryToken returns the token of an unsigned request.
func deliveryToken(r *http.Request) []byte { return header(r, "X-Quietly-Delivery-Token") }

func (a *API) submitMessage(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Quietly-Version") != wire.Version {
		a.fail(w, r, wire.Errorf(wire.CodeVersionMismatch, "unsupported protocol version"))
		return
	}
	var in wire.SubmitMessage
	if err := readJSON(w, r, &in); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := a.mailbox.Submit(r.Context(), a.sourceKey(r), deliveryToken(r), &in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusAccepted, out)
}

func (a *API) fetchMessages(w http.ResponseWriter, r *http.Request) {
	c, _, err := a.auth.Authenticate(w, r, maxBody)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	defer c.Release()
	limit := 0
	if v := r.URL.Query().Get("limit"); v != "" {
		if limit, err = strconv.Atoi(v); err != nil || limit < 1 {
			a.fail(w, r, wire.Errorf(wire.CodeInvalidPayload, "limit must be a positive number"))
			return
		}
	}
	out, err := a.mailbox.Fetch(r.Context(), c.UserID, c.DeviceID, limit)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	c.Release()
	a.answer(w, r, http.StatusOK, out)
}

func (a *API) websocket(w http.ResponseWriter, r *http.Request) {
	c, _, err := a.auth.Authenticate(w, r, maxBody)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	c.Release() // the handshake can take long
	a.hub.Serve(w, r, c.UserID, c.DeviceID, func(ctx context.Context, register func()) bool {
		defer a.auth.Shared(c.UserID)()
		if !a.registry.Listed(ctx, c) {
			return false
		}
		register()
		// Whoever removes the device now finds the connection.
		return a.registry.Listed(ctx, c)
	})
}

func (a *API) putPush(w http.ResponseWriter, r *http.Request) {
	c, q, err := a.auth.Authenticate(w, r, maxBody)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	defer c.Release()
	var in wire.PutPush
	if err := decode(q.Body(), &in); err != nil {
		a.fail(w, r, err)
		return
	}
	active, err := a.wake.PutPush(r.Context(), db.DeviceKey{UserID: c.UserID, DeviceID: c.DeviceID}, &in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusOK, &wire.PushState{V: wire.Version, Active: active})
}

// wakeSocket serves a locked phone, which has no key to sign with (§14.3).
func (a *API) wakeSocket(w http.ResponseWriter, r *http.Request) {
	if err := a.wake.Serve(w, r, header(r, "X-Quietly-Wake-Token")); err != nil {
		a.fail(w, r, err)
	}
}
