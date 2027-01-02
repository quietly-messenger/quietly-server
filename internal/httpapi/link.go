package httpapi

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/quietly-messenger/quietly-server/internal/linkbox"
)

// linkID reads the id of a mailbox. It is a secret and therefore not part of
// the path.
func linkID(r *http.Request) []byte { return header(r, "X-Quietly-Link") }

func (a *API) putLink(w http.ResponseWriter, r *http.Request) {
	b, err := readBody(w, r, linkbox.MaxBytes)
	if err == nil {
		err = a.link.Put(linkID(r), chi.URLParam(r, "field"), b, func() bool { return a.links.Allow("", a.sourceKey(r)) })
	}
	if err != nil {
		a.fail(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *API) getLink(w http.ResponseWriter, r *http.Request) {
	b, err := a.link.Get(linkID(r), chi.URLParam(r, "field"))
	if err != nil {
		a.fail(w, r, err)
		return
	}
	opaque(w)
	_, _ = w.Write(b) //nolint:gosec // never shown: see opaque
}

func (a *API) deleteLink(w http.ResponseWriter, r *http.Request) {
	a.link.Delete(linkID(r))
	w.WriteHeader(http.StatusNoContent)
}
