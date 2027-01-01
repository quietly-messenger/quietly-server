package testkit

import (
	"bytes"
	"net/http"
	"strconv"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/attachment"

	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Upload is an attachment on its way to the server.
type Upload struct {
	URL      string
	Source   string // X-Forwarded-For
	Object   []byte
	WriteKey []byte
	wire.AttachmentCreated
}

// Object encrypts size bytes as a sender does.
func Object(t testing.TB, size int) []byte {
	t.Helper()
	var out bytes.Buffer
	if _, _, err := attachment.Encrypt(&out, bytes.NewReader(Random(size)), int64(size)); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

// NewUpload prepares an upload of an object.
func NewUpload(url string, object []byte) *Upload {
	return &Upload{URL: url, Object: object, WriteKey: Random(32)}
}

func (u *Upload) header() http.Header {
	h := http.Header{}
	if u.Source != "" {
		h.Set("X-Forwarded-For", u.Source)
	}
	if u.ID != nil {
		h.Set("X-Quietly-Object", wire.EncodeBytes(u.ID))
	}
	return h
}

// Create asks for room with a delivery token of the recipient.
func (u *Upload) Create(t testing.TB, to *Device, token []byte) *Response {
	t.Helper()
	h := u.header()
	h.Set("X-Quietly-Delivery-Token", wire.EncodeBytes(token))
	r := Do(t, http.MethodPost, u.URL+"/v2/attachments", h, JSON(t, &wire.CreateAttachment{
		V: wire.Version, Recipient: to.Acc.ID.String(), Size: int64(len(u.Object)), WriteHash: Hash(u.WriteKey),
	}))
	if r.Status == http.StatusCreated {
		r.JSON(t, &u.AttachmentCreated)
	}
	return r
}

// Part returns the bytes of a part.
func (u *Upload) Part(n int) []byte {
	return u.Object[n*u.PartBytes : min((n+1)*u.PartBytes, len(u.Object))]
}

// Put uploads body as part n.
func (u *Upload) Put(t testing.TB, n int, body []byte) *Response {
	t.Helper()
	return u.Call(t, http.MethodPut, "/parts/"+strconv.Itoa(n), body)
}

// Call sends a request that the write key authorises.
func (u *Upload) Call(t testing.TB, method, path string, body []byte) *Response {
	t.Helper()
	h := u.header()
	h.Set("X-Quietly-Write-Key", wire.EncodeBytes(u.WriteKey))
	return Do(t, method, u.URL+"/v2/attachments"+path, h, body)
}

// State asks which parts are there.
func (u *Upload) State(t testing.TB) *wire.AttachmentParts {
	t.Helper()
	var out wire.AttachmentParts
	u.Call(t, http.MethodGet, "/parts", nil).Want(t, http.StatusOK, "").JSON(t, &out)
	return &out
}

// Get downloads the object, or a range of it.
func (u *Upload) Get(t testing.TB, byteRange string) *Response {
	t.Helper()
	h := u.header()
	if byteRange != "" {
		h.Set("Range", "bytes="+byteRange)
	}
	return Do(t, http.MethodGet, u.URL+"/v2/attachments", h, nil)
}

// Uploaded stores a complete object for a recipient.
func Uploaded(t testing.TB, to *Device, object []byte) *Upload {
	t.Helper()
	u := NewUpload(to.URL, object)
	u.Create(t, to, to.Acc.Contact).Want(t, http.StatusCreated, "")
	for n := range u.Parts {
		u.Put(t, n, u.Part(n)).Want(t, http.StatusNoContent, "")
	}
	u.Call(t, http.MethodPost, "/complete", nil).Want(t, http.StatusNoContent, "")
	return u
}
