package httpapi

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// readJSON reads the body of a request that is not signed.
func readJSON(w http.ResponseWriter, r *http.Request, dst wire.Versioned) error {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return wire.Errorf(wire.CodePayloadTooLarge, "request body too large")
		}
		return wire.Errorf(wire.CodeInvalidPayload, "could not read the request body")
	}
	return decode(b, dst)
}

// deliveryToken returns the token of an unsigned request, or nil if it is
// missing or malformed. The service then refuses it like any other wrong one.
func deliveryToken(r *http.Request) []byte {
	b, err := wire.DecodeBytes(r.Header.Get("X-Quietly-Delivery-Token"))
	if err != nil {
		return nil
	}
	return b
}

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
	wire.WriteJSON(w, http.StatusOK, out)
}

func (a *API) websocket(w http.ResponseWriter, r *http.Request) {
	c, _, err := a.auth.Authenticate(w, r, maxBody)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	a.hub.Serve(w, r, c.UserID, c.DeviceID, func(ctx context.Context) bool {
		return a.registry.Listed(ctx, c.UserID, c.DeviceID)
	})
}
