package httpapi

import (
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/quietly-messenger/quietly-crypto/attachment"

	"github.com/quietly-messenger/quietly-server/internal/blobs"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// stall is how long the transfer of one part may take, and how long a download
// may stand still.
const stall = 2 * time.Minute

// header returns a binary header value, or nil if it is missing or malformed.
// The service then refuses it like any other wrong one.
func header(r *http.Request, name string) []byte {
	b, err := wire.DecodeBytes(r.Header.Get(name))
	if err != nil {
		return nil
	}
	return b
}

// handle reads the headers that name an object. They are not in the path,
// because paths end up in access logs.
func handle(r *http.Request) blobs.Handle {
	return blobs.Handle{ID: header(r, "X-Quietly-Object"), WriteKey: header(r, "X-Quietly-Write-Key")}
}

func (a *API) createAttachment(w http.ResponseWriter, r *http.Request) {
	var in wire.CreateAttachment
	if err := readJSON(w, r, &in); err != nil {
		a.fail(w, r, err)
		return
	}
	out, err := a.blobs.Create(r.Context(), a.sourceKey(r), deliveryToken(r), &in)
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusCreated, out)
}

func (a *API) putPart(w http.ResponseWriter, r *http.Request) {
	s := chi.URLParam(r, "n")
	n, err := strconv.ParseUint(s, 10, 16)
	if err != nil || strconv.FormatUint(n, 10) != s {
		a.fail(w, r, wire.Errorf(wire.CodeInvalidPayload, "malformed part number"))
		return
	}
	body := http.MaxBytesReader(w, r.Body, attachment.PartSize+1)
	err = a.blobs.PutPart(r.Context(), a.sourceKey(r), handle(r), int64(n), r.ContentLength, body, func() {
		// Parts have a read timeout of their own (§10.2). Only test servers
		// cannot set one.
		c := http.NewResponseController(w)
		_ = c.SetReadDeadline(time.Now().Add(stall))
		_ = c.SetWriteDeadline(time.Now().Add(stall + 10*time.Second))
	})
	if err != nil {
		// Many clients look at the answer only after they have sent the whole
		// body, so take it even if it is of no use.
		_, _ = io.Copy(io.Discard, body)
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) attachmentParts(w http.ResponseWriter, r *http.Request) {
	out, err := a.blobs.Parts(r.Context(), handle(r))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	wire.WriteJSON(w, http.StatusOK, out)
}

func (a *API) completeAttachment(w http.ResponseWriter, r *http.Request) {
	if err := a.blobs.Complete(r.Context(), handle(r)); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) deleteAttachment(w http.ResponseWriter, r *http.Request) {
	if err := a.blobs.Delete(r.Context(), handle(r)); err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) getAttachment(w http.ResponseWriter, r *http.Request) {
	c, err := a.blobs.Open(r.Context(), header(r, "X-Quietly-Object"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	defer c.Close()
	opaque(w)
	http.ServeContent(w, r, "", time.Time{}, &moving{ReadSeeker: c, c: http.NewResponseController(w)})
}

// opaque marks the answer as bytes that are for an app and that no browser
// should interpret or keep.
func opaque(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
}

// moving extends the write deadline with every piece that is read for sending,
// so that a large download may take long but not stand still.
type moving struct {
	io.ReadSeeker
	c *http.ResponseController
}

func (m *moving) Read(p []byte) (int, error) {
	_ = m.c.SetWriteDeadline(time.Now().Add(stall))
	return m.ReadSeeker.Read(p)
}
