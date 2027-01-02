package testkit

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"
	"github.com/quietly-messenger/quietly-crypto/pow"

	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Account is what the owner of an account knows.
type Account struct {
	ID         account.UserID
	Username   string
	Host       string
	AIK        *cryptocore.CompositePrivateKey
	List       *account.List
	RawList    []byte
	ListSig    []byte
	IntroToken []byte
	Contact    []byte // the contact token
	ContactVer uint32
}

// Device is one device with its keys.
type Device struct {
	t    testing.TB
	URL  string // http://host:port
	Acc  *Account
	ID   uint16
	Keys *account.DeviceKeys
	Rec  []byte

	manifestID uint32
}

// Random returns n random bytes.
func Random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// Hash is SHA-256 as a slice.
func Hash(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

func must[T any](t testing.TB) func(T, error) T {
	return func(v T, err error) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

// Response is an answer of the server.
type Response struct {
	Status int
	Header http.Header
	Body   []byte
}

// Code returns the error code of the answer.
func (r *Response) Code() wire.Code {
	var e struct {
		Code wire.Code `json:"code"`
	}
	_ = json.Unmarshal(r.Body, &e)
	return e.Code
}

// JSON decodes the answer.
func (r *Response) JSON(t testing.TB, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("decode %d %s: %v", r.Status, r.Body, err)
	}
}

// Want fails the test unless the answer has this status and, for an error,
// this code.
func (r *Response) Want(t testing.TB, status int, code wire.Code) *Response {
	t.Helper()
	if r.Status != status || r.Code() != code {
		t.Fatalf("got %d %q, want %d %q; body %.300s", r.Status, r.Code(), status, code, r.Body)
	}
	return r
}

// Do sends a request and reads the answer.
func Do(t testing.TB, method, url string, header http.Header, body []byte) *Response {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, url, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return &Response{Status: res.StatusCode, Header: res.Header, Body: b}
}

// Get sends an unsigned GET.
func Get(t testing.TB, url string) *Response { return Do(t, http.MethodGet, url, nil, nil) }

// JSON encodes v.
func JSON(t testing.TB, v any) []byte {
	t.Helper()
	return must[[]byte](t)(json.Marshal(v))
}

// Sign returns the headers of a signed request.
func (d *Device) Sign(method, path string, body []byte) http.Header {
	d.t.Helper()
	q := account.Request{
		Host: strings.TrimPrefix(d.URL, "http://"), Method: method, Path: path,
		TimestampMS: time.Now().UnixMilli(), Nonce: must[string](d.t)(account.NewRequestNonce()), Body: body,
	}
	return SignedHeaders(d.Acc.ID.String()+"."+strconv.Itoa(int(d.ID)), &q, must[[]byte](d.t)(q.Sign(d.Keys.DSK)))
}

// SignedHeaders builds the headers for a request and its signature.
func SignedHeaders(device string, q *account.Request, sig []byte) http.Header {
	h := http.Header{}
	h.Set("X-Quietly-Version", wire.Version)
	h.Set("X-Quietly-Device", device)
	h.Set("X-Quietly-Timestamp", strconv.FormatInt(q.TimestampMS, 10))
	h.Set("X-Quietly-Nonce", q.Nonce)
	h.Set("X-Quietly-Signature", wire.EncodeBytes(sig))
	return h
}

// Call sends a signed request with v as its JSON body, or none if v is nil.
func (d *Device) Call(method, path string, v any) *Response {
	d.t.Helper()
	var body []byte
	if v != nil {
		body = JSON(d.t, v)
	}
	return Do(d.t, method, d.URL+path, d.Sign(method, path, body), body)
}

// NewDevice creates the keys and the record of a device of acc.
func NewDevice(t testing.TB, url string, acc *Account, id uint16) *Device {
	t.Helper()
	d := &Device{t: t, URL: url, Acc: acc, ID: id, Keys: must[*account.DeviceKeys](t)(account.GenerateDeviceKeys())}
	d.Rec = must[[]byte](t)(d.Keys.Record(acc.ID, id, uint64(time.Now().UnixMilli())))
	return d
}

// Manifest signs a new manifest with n one-time prekeys.
func (d *Device) Manifest(n int) wire.SignedManifest {
	d.t.Helper()
	return d.ManifestAt(n, time.Now())
}

// ManifestAt is Manifest with a chosen date.
func (d *Device) ManifestAt(n int, at time.Time) wire.SignedManifest {
	d.t.Helper()
	d.manifestID++
	gen := must[*cryptocore.Hybrid1024Private](d.t)
	m := account.Manifest{
		UserID: d.Acc.ID, DeviceID: d.ID, ManifestID: d.manifestID, CreatedAt: uint64(at.UnixMilli()),
		SignedPrekey: account.PrekeyPublic{ID: d.manifestID, Key: gen(cryptocore.GenerateHybrid1024()).Public()},
	}
	var out wire.SignedManifest
	for i := range n {
		pub := gen(cryptocore.GenerateHybrid1024()).Public().Bytes()
		id := d.manifestID*100 + uint32(i) + 1
		m.OneTime = append(m.OneTime, account.OneTimeEntry{ID: id, Hash: account.OneTimeHash(pub)})
		out.OneTime = append(out.OneTime, wire.Prekey{ID: id, Key: pub})
	}
	raw, sig, err := account.SignManifest(d.Keys.DSK, &m)
	if err != nil {
		d.t.Fatal(err)
	}
	out.Manifest, out.Sig = raw, sig
	return out
}

// Entry returns the device's entry in a list.
func (d *Device) Entry(primary bool) account.ListEntry {
	return account.ListEntry{DeviceID: d.ID, Primary: primary, Suite: wire.Suite, RecordHash: account.RecordHash(d.Rec)}
}

// Next signs the next version of the account's list with these entries. change
// may alter the list before it is signed. The account keeps its old list until
// Accept.
func (a *Account) Next(t testing.TB, change func(*account.List), entries ...account.ListEntry) wire.SignedList {
	t.Helper()
	l := *a.List
	l.Version++
	l.IssuedAt = uint64(time.Now().UnixMilli())
	l.Entries = entries
	for _, e := range entries {
		l.NextDeviceID = max(l.NextDeviceID, e.DeviceID+1)
	}
	if change != nil {
		change(&l)
	}
	raw, sig, err := account.SignList(a.AIK, &l)
	if err != nil {
		t.Fatal(err)
	}
	return wire.SignedList{List: raw, Sig: sig}
}

// Accept makes a signed list the account's current one.
func (a *Account) Accept(t testing.TB, l wire.SignedList) {
	t.Helper()
	a.List, a.RawList, a.ListSig = must[*account.List](t)(account.ParseList(l.List)), l.List, l.Sig
}

// NewAccount prepares an account with its first device and the body that
// registers it, without the proof of work.
func NewAccount(t testing.TB, url, username string) (*Device, *wire.CreateAccount) {
	t.Helper()
	a := &Account{
		Username: username, Host: strings.TrimPrefix(url, "http://"),
		AIK:        must[*cryptocore.CompositePrivateKey](t)(cryptocore.GenerateCompositeKey()),
		IntroToken: Random(32), Contact: Random(32), ContactVer: 1,
	}
	a.ID = must[account.UserID](t)(account.DeriveUserID(a.AIK.PublicKey()))
	a.List = &account.List{UserID: a.ID, NextDeviceID: 1, Username: username, Host: a.Host}
	d := NewDevice(t, url, a, 1)
	l := a.Next(t, nil, d.Entry(true))
	a.Accept(t, l)
	in := &wire.CreateAccount{
		V: wire.Version, Username: username, AIK: a.AIK.PublicKey(), Record: d.Rec,
		IntroToken: a.IntroToken, SignedList: l, SignedManifest: d.Manifest(3),
	}
	in.ContactToken.Hash, in.ContactToken.Ver = Hash(a.Contact), 1
	return d, in
}

// SolvePow fetches a challenge and puts its solution into in.
func SolvePow(t testing.TB, url string, in *wire.CreateAccount) {
	t.Helper()
	var info wire.ServerInfo
	Get(t, url+"/v2/server").JSON(t, &info)
	nonce := must[uint64](t)(pow.SolveRegistration(info.Pow.Challenge, in.Username, info.Pow.Bits))
	in.Pow = wire.Pow{Challenge: info.Pow.Challenge, Nonce: &nonce}
}

// Register creates an account on the server and returns its first device.
func Register(t testing.TB, url, username string) *Device {
	t.Helper()
	d, in := NewAccount(t, url, username)
	SolvePow(t, url, in)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, http.StatusCreated, "")
	return d
}

// DeleteStatement signs the deletion of the account with an account key.
func (a *Account) DeleteStatement(t testing.TB, key *cryptocore.CompositePrivateKey, at time.Time) *wire.DeleteAccount {
	t.Helper()
	ts := uint64(at.UnixMilli())
	sig := must[[]byte](t)(account.SignDelete(key, a.ID, ts))
	return &wire.DeleteAccount{V: wire.Version, DeleteStatement: wire.DeleteStatement{TimestampMs: ts, Sig: sig}}
}

// DeleteAccount deletes the account from this device.
func (d *Device) DeleteAccount() *Response {
	d.t.Helper()
	return d.Call(http.MethodDelete, "/v2/account", d.Acc.DeleteStatement(d.t, d.Acc.AIK, time.Now()))
}
