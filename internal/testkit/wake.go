package testkit

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// PutWake registers a wake token.
func (d *Device) PutWake(token []byte) *Response {
	d.t.Helper()
	in := &wire.PutWake{V: wire.Version}
	if token != nil {
		in.Hash = Hash(token)
	}
	return d.Call(http.MethodPut, "/v2/devices/self/wake", in)
}

// DialWake opens a wake socket. It is nil if the server refuses.
func DialWake(t testing.TB, url string, token []byte) (sock *Socket, status int) {
	t.Helper()
	h := http.Header{}
	h.Set("X-Quietly-Wake-Token", wire.EncodeBytes(token))
	return Dial(t, url, "/v2/wake", h)
}

// PushMessage is what a phone gets through its push distributor.
type PushMessage struct {
	Type  string     `json:"type"`
	Value wire.Bytes `json:"value"`
	Size  int64      `json:"-"` // of the encrypted message
}

// Distributor is a push provider with one subscription, and the app behind it.
type Distributor struct {
	t      testing.TB
	URL    string
	Status atomic.Int32 // what it answers
	Got    chan PushMessage
	key    *ecdh.PrivateKey
	auth   []byte
}

// NewDistributor starts a push provider on loopback.
func NewDistributor(t testing.TB) *Distributor {
	t.Helper()
	d := &Distributor{t: t, Got: make(chan PushMessage, 100), auth: Random(16)}
	d.key = must[*ecdh.PrivateKey](t)(ecdh.P256().GenerateKey(rand.Reader))
	d.Status.Store(http.StatusCreated)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || r.Header.Get("Urgency") != "high" {
			t.Errorf("push request: %v, %v", err, r.Header)
		}
		status := int(d.Status.Load())
		if status < 300 {
			d.Got <- d.open(body)
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	d.URL = srv.URL + "/up/abc"
	return d
}

// open decrypts a message as RFC 8291 says.
func (d *Distributor) open(body []byte) PushMessage {
	salt, as, sealed := body[:16], body[21:86], body[86:]
	pub := must[*ecdh.PublicKey](d.t)(ecdh.P256().NewPublicKey(as))
	shared := must[[]byte](d.t)(d.key.ECDH(pub))
	info := "WebPush: info\x00" + string(d.key.PublicKey().Bytes()) + string(as)
	ikm := must[[]byte](d.t)(hkdf.Key(sha256.New, shared, d.auth, info, 32))
	key := must[[]byte](d.t)(hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: aes128gcm\x00", 16))
	nonce := must[[]byte](d.t)(hkdf.Key(sha256.New, ikm, salt, "Content-Encoding: nonce\x00", 12))
	gcm := must[cipher.AEAD](d.t)(cipher.NewGCM(must[cipher.Block](d.t)(aes.NewCipher(key))))
	plain := must[[]byte](d.t)(gcm.Open(nil, nonce, sealed, nil))
	for len(plain) > 0 && plain[len(plain)-1] == 0 {
		plain = plain[:len(plain)-1]
	}
	m := PushMessage{Size: int64(len(body))}
	if len(plain) == 0 || plain[len(plain)-1] != 2 {
		d.t.Error("the push message has no end mark")
		return m
	}
	if err := json.Unmarshal(plain[:len(plain)-1], &m); err != nil {
		d.t.Error(err)
	}
	return m
}

// Next returns the next message, which has to come soon and have this type.
func (d *Distributor) Next(typ string) PushMessage {
	d.t.Helper()
	select {
	case m := <-d.Got:
		if m.Type != typ {
			d.t.Fatalf("got push %+v, want %s", m, typ)
		}
		return m
	case <-time.After(5 * time.Second):
		d.t.Fatalf("no push %s came", typ)
		return PushMessage{}
	}
}

// Subscription is the request that registers this distributor.
func (d *Distributor) Subscription() *wire.PutPush {
	return &wire.PutPush{V: wire.Version, Endpoint: &d.URL, P256DH: d.key.PublicKey().Bytes(), Auth: d.auth}
}

// PutPush registers a subscription and returns whether it is in use.
func (d *Device) PutPush(in *wire.PutPush) bool {
	d.t.Helper()
	var out wire.PushState
	d.Call(http.MethodPut, "/v2/devices/self/push", in).Want(d.t, http.StatusOK, "").JSON(d.t, &out)
	return out.Active
}
