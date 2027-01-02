package httpapi_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"

	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// verifyIdentity checks an answer the way a contact's client does.
func verifyIdentity(t *testing.T, a *testkit.Account, r *testkit.Response, pinned []byte) (verified *account.Identity, raw *wire.Identity) {
	t.Helper()
	var id wire.Identity
	r.Want(t, 200, "").JSON(t, &id)
	q := &account.IdentityQuery{
		UserID: a.ID, Host: a.Host, Username: id.Username, PinnedKey: pinned,
		Key: id.AIK, List: id.List, ListSig: id.Sig,
	}
	for _, rec := range id.Records {
		q.Records = append(q.Records, rec)
	}
	for _, s := range id.Resets {
		q.Resets = append(q.Resets, account.SignedReset{Statement: s.Statement, Signature: s.Sig})
	}
	v, err := account.VerifyIdentity(q)
	if err != nil {
		t.Fatalf("a client would refuse this identity: %v", err)
	}
	return v, &id
}

func TestRegisterAndLookUp(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	alice := testkit.Register(t, s.URL, "alice")

	byName := testkit.Get(t, s.URL+"/v2/users/alice")
	v, id := verifyIdentity(t, alice.Acc, byName, nil)
	if len(v.Devices) != 1 || id.UserID != alice.Acc.ID.String() || !bytes.Equal(id.IntroToken, alice.Acc.IntroToken) {
		t.Fatalf("wrong identity: %+v", id)
	}
	if got := byName.Header.Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q", got)
	}
	byID := testkit.Get(t, s.URL+"/v2/identity/"+alice.Acc.ID.String())
	if !bytes.Equal(byID.Body, byName.Body) {
		t.Error("the two lookups differ")
	}
	for _, path := range []string{"/v2/users/nobody", "/v2/users/Alice", "/v2/users/%00%00%00",
		"/v2/identity/" + strings.ToUpper(alice.Acc.ID.String()), "/v2/identity/x"} {
		testkit.Get(t, s.URL+path).Want(t, 404, wire.CodeUserNotFound)
	}
	testkit.Get(t, s.URL+"/v2/nothing").Want(t, 404, wire.CodeNotFound)

	// The bundle verifies under the device found through the identity.
	var b wire.Bundle
	testkit.Get(t, s.URL+"/v2/identity/"+id.UserID+"/devices/1/bundle").Want(t, 200, "").JSON(t, &b)
	if _, err := account.VerifyBundle(&account.BundleQuery{
		Device: v.Devices[0], Manifest: b.Manifest, Signature: b.Sig, OneTimeID: b.OneTime.ID, OneTime: b.OneTime.Key,
		NowMS: uint64(time.Now().UnixMilli()),
	}); err != nil {
		t.Fatalf("a client would refuse this bundle: %v", err)
	}
	testkit.Get(t, s.URL+"/v2/identity/"+id.UserID+"/devices/2/bundle").Want(t, 404, wire.CodeDeviceUnknown)
}

func TestRegistrationChecks(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.PowBits = 8 })
	testkit.Register(t, s.URL, "taken")

	other, otherIn := testkit.NewAccount(t, s.URL, "other")
	for name, tc := range map[string]struct {
		user   string
		change func(d *testkit.Device, in *wire.CreateAccount)
		status int
		code   wire.Code
	}{
		"username syntax":    {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.Username = "User1" }, 400, wire.CodeUsernameInvalid},
		"username taken":     {"taken", nil, 409, wire.CodeUsernameTaken},
		"version":            {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.V = "quietly/1" }, 400, wire.CodeVersionMismatch},
		"no proof":           {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.Pow = wire.Pow{} }, 400, wire.CodeInvalidPayload},
		"wrong proof":        {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { *in.Pow.Nonce += 1 << 40 }, 400, wire.CodePowInvalid},
		"foreign challenge":  {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.Pow.Challenge[30] ^= 1 }, 400, wire.CodePowInvalid},
		"short token":        {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.IntroToken = in.IntroToken[:31] }, 400, wire.CodeInvalidPayload},
		"token version":      {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.ContactToken.Ver = 2 }, 400, wire.CodeInvalidPayload},
		"record of another":  {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.Record = other.Rec }, 400, wire.CodeInvalidPayload},
		"list of another":    {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.SignedList = otherIn.SignedList }, 401, wire.CodeSignatureInvalid},
		"list signature":     {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.SignedList.Sig[5] ^= 1 }, 401, wire.CodeSignatureInvalid},
		"manifest signature": {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.SignedManifest.Sig[3370] ^= 1 }, 401, wire.CodeSignatureInvalid},
		"prekey swapped":     {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.OneTime[0].Key[7] ^= 1 }, 400, wire.CodeInvalidPayload},
		"prekey missing":     {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.OneTime = in.OneTime[1:] }, 400, wire.CodeInvalidPayload},
		"prekey twice":       {"user1", func(_ *testkit.Device, in *wire.CreateAccount) { in.OneTime[0] = in.OneTime[1] }, 400, wire.CodeInvalidPayload},
		"list names another user": {"user1", func(d *testkit.Device, in *wire.CreateAccount) {
			d.Acc.List.Version = 0
			in.SignedList = d.Acc.Next(t, func(l *account.List) { l.Username = "user2" }, d.Entry(true))
		}, 400, wire.CodeInvalidPayload},
		"list names another server": {"user1", func(d *testkit.Device, in *wire.CreateAccount) {
			d.Acc.List.Version = 0
			in.SignedList = d.Acc.Next(t, func(l *account.List) { l.Host = "evil.example" }, d.Entry(true))
		}, 400, wire.CodeInvalidPayload},
		"list version 2": {"user1", func(d *testkit.Device, in *wire.CreateAccount) {
			in.SignedList = d.Acc.Next(t, nil, d.Entry(true))
		}, 400, wire.CodeInvalidPayload},
		"old manifest": {"user1", func(d *testkit.Device, in *wire.CreateAccount) {
			in.SignedManifest = d.ManifestAt(1, time.Now().Add(-46*24*time.Hour))
		}, 400, wire.CodeInvalidPayload},
		"manifest from the future": {"user1", func(d *testkit.Device, in *wire.CreateAccount) {
			in.SignedManifest = d.ManifestAt(1, time.Now().Add(10*time.Minute))
		}, 400, wire.CodeInvalidPayload},
	} {
		d, in := testkit.NewAccount(t, s.URL, tc.user)
		testkit.SolvePow(t, s.URL, in)
		if tc.change != nil {
			tc.change(d, in)
		}
		r := d.Call(http.MethodPost, "/v2/accounts", in)
		if r.Status != tc.status || r.Code() != tc.code {
			t.Errorf("%s: got %d %s, want %d %s", name, r.Status, r.Body, tc.status, tc.code)
		}
	}
	if n := s.Count(t, `SELECT count(*) FROM accounts`); n != 1 {
		t.Fatalf("%d accounts exist, want 1", n)
	}

	// The request has to be signed by the new device itself.
	d, in := testkit.NewAccount(t, s.URL, "user1")
	testkit.SolvePow(t, s.URL, in)
	body := testkit.JSON(t, in)
	good := *d.Keys
	d.Keys = other.Keys
	h := d.Sign(http.MethodPost, "/v2/accounts", body)
	testkit.Do(t, http.MethodPost, s.URL+"/v2/accounts", h, body).Want(t, 401, wire.CodeSignatureInvalid)

	// The failed attempt spent the proof, although everything else was fine.
	d.Keys = &good
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 400, wire.CodePowStale)
	testkit.SolvePow(t, s.URL, in)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 201, "")

	// The same account key again, under another name.
	d.Acc.Username, d.Acc.List.Username, d.Acc.List.Version = "user9", "user9", 0
	in.Username, in.SignedList = "user9", d.Acc.Next(t, nil, d.Entry(true))
	testkit.SolvePow(t, s.URL, in)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 409, wire.CodeConflict)
}

func TestRegistrationSwitch(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d, in := testkit.NewAccount(t, s.URL, "alice")
	testkit.SolvePow(t, s.URL, in)

	mode := func() string {
		var info wire.ServerInfo
		testkit.Get(t, s.URL+"/v2/server").JSON(t, &info)
		return info.Registration
	}
	s.Exec(t, `UPDATE server_settings SET value = 'closed' WHERE name = 'registration_mode'`)
	if mode() != "closed" {
		t.Fatalf("mode is %q", mode())
	}
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 403, wire.CodeRegistrationClosed)

	// A value this version does not know must not open anything.
	s.Exec(t, `UPDATE server_settings SET value = 'later' WHERE name = 'registration_mode'`)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 403, wire.CodeRegistrationClosed)

	// A refusal comes before the proof of work, so the same one still works.
	if err := s.Store.SetRegistrationMode(context.Background(), "open"); err != nil {
		t.Fatal(err)
	}
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 201, "")
}

func TestOneUsernameForManyAtOnce(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	const n = 8
	var wg sync.WaitGroup
	got := make([]int, n)
	for i := range n {
		d, in := testkit.NewAccount(t, s.URL, "popular")
		testkit.SolvePow(t, s.URL, in)
		wg.Go(func() { got[i] = d.Call(http.MethodPost, "/v2/accounts", in).Status })
	}
	wg.Wait()
	created := 0
	for _, st := range got {
		if st == 201 {
			created++
		} else if st != 409 {
			t.Errorf("unexpected status %d", st)
		}
	}
	if created != 1 {
		t.Fatalf("%d accounts got the name", created)
	}
}

func TestRequestSignatures(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	alice := testkit.Register(t, s.URL, "alice")
	const path = "/v2/account/state"
	get := func(h http.Header) *testkit.Response { return testkit.Do(t, http.MethodGet, s.URL+path, h, nil) }

	h := alice.Sign(http.MethodGet, path, nil)
	get(h).Want(t, 200, "")
	get(h).Want(t, 401, wire.CodeNonceReplayed)

	signAt := func(at time.Time, host string) http.Header {
		nonce, _ := account.NewRequestNonce()
		q := account.Request{Host: host, Method: http.MethodGet, Path: path, TimestampMS: at.UnixMilli(), Nonce: nonce}
		sig, err := q.Sign(alice.Keys.DSK)
		if err != nil {
			t.Fatal(err)
		}
		return testkit.SignedHeaders(alice.Acc.ID.String()+".1", &q, sig)
	}
	get(signAt(time.Now(), alice.Acc.Host)).Want(t, 200, "")
	get(signAt(time.Now().Add(-2*time.Minute), alice.Acc.Host)).Want(t, 401, wire.CodeTimestampOutOfWindow)
	get(signAt(time.Now().Add(2*time.Minute), alice.Acc.Host)).Want(t, 401, wire.CodeTimestampOutOfWindow)
	// A request that was signed for another server and is passed on to this one.
	get(signAt(time.Now(), "other.example")).Want(t, 401, wire.CodeSignatureInvalid)

	for name, change := range map[string]func(http.Header){
		"no version":   func(h http.Header) { h.Del("X-Quietly-Version") },
		"no signature": func(h http.Header) { h.Del("X-Quietly-Signature") },
		"short nonce":  func(h http.Header) { h.Set("X-Quietly-Nonce", "AAAA") },
		"loose nonce":  func(h http.Header) { h.Set("X-Quietly-Nonce", "AAAAAAAAAAAAAAAAAAAAAB") },
		"bad device":   func(h http.Header) { h.Set("X-Quietly-Device", "x.1") },
		"padded id":    func(h http.Header) { h.Set("X-Quietly-Device", alice.Acc.ID.String()+".01") },
	} {
		h := alice.Sign(http.MethodGet, path, nil)
		change(h)
		if r := get(h); r.Status != 401 || r.Code() != wire.CodeSignatureMissing {
			t.Errorf("%s: got %d %s", name, r.Status, r.Body)
		}
	}
	h = alice.Sign(http.MethodGet, path, nil)
	h.Set("X-Quietly-Device", alice.Acc.ID.String()+".2")
	get(h).Want(t, 404, wire.CodeDeviceUnknown)

	// Both halves of the signature count.
	for _, i := range []int{0, 3309} {
		h := alice.Sign(http.MethodGet, path, nil)
		sig, _ := wire.DecodeBytes(h.Get("X-Quietly-Signature"))
		sig[i] ^= 1
		h.Set("X-Quietly-Signature", wire.EncodeBytes(sig))
		get(h).Want(t, 401, wire.CodeSignatureInvalid)
	}
	// The path with its query is signed.
	h = alice.Sign(http.MethodGet, path, nil)
	testkit.Do(t, http.MethodGet, s.URL+path+"?start=7", h, nil).Want(t, 401, wire.CodeSignatureInvalid)
	// So is the body.
	h = alice.Sign(http.MethodPut, "/v2/account/intro-token", []byte(`{}`))
	testkit.Do(t, http.MethodPut, s.URL+"/v2/account/intro-token", h, []byte(`{ }`)).Want(t, 401, wire.CodeSignatureInvalid)
}

func TestDeviceList(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	p := testkit.Register(t, s.URL, "alice")
	a := p.Acc
	put := func(by *testkit.Device, l wire.SignedList, recs ...[]byte) *testkit.Response {
		t.Helper()
		in := &wire.PutDeviceList{V: wire.Version, SignedList: l}
		for _, r := range recs {
			in.Records = append(in.Records, r)
		}
		return by.Call(http.MethodPut, "/v2/device-list", in)
	}

	pc := testkit.NewDevice(t, s.URL, a, 2)
	linked := a.Next(t, nil, p.Entry(true), pc.Entry(false))
	put(p, linked).Want(t, 400, wire.CodeInvalidPayload) // the record is missing
	put(p, linked, pc.Rec, pc.Rec).Want(t, 400, wire.CodeInvalidPayload)
	put(p, linked, testkit.NewDevice(t, s.URL, a, 2).Rec).Want(t, 400, wire.CodeInvalidPayload)
	put(p, linked, pc.Rec).Want(t, 204, "")
	put(p, linked, pc.Rec).Want(t, 204, "") // a repeat after a lost response

	// A linked device has no prekeys until it uploads them itself.
	bundle := s.URL + "/v2/identity/" + a.ID.String() + "/devices/2/bundle"
	testkit.Get(t, bundle).Want(t, 409, wire.CodeDeviceNotReady)
	pc.Call(http.MethodPut, "/v2/devices/self/prekeys", &wire.PutPrekeys{V: wire.Version, SignedManifest: pc.Manifest(2)}).Want(t, 204, "")
	testkit.Get(t, bundle).Want(t, 200, "")

	// Only the primary publishes, and the version grows.
	stale := a.Next(t, nil, p.Entry(true))
	a.Accept(t, linked)
	next := a.Next(t, nil, p.Entry(true))
	put(pc, next).Want(t, 403, wire.CodeForbidden)
	put(p, stale).Want(t, 409, wire.CodeListConflict)
	put(p, a.Next(t, func(l *account.List) { l.Version += 1000 }, p.Entry(true))).Want(t, 409, wire.CodeListConflict)
	// The primary cannot hand its role over this way.
	put(p, a.Next(t, nil, p.Entry(false), pc.Entry(true))).Want(t, 400, wire.CodeInvalidPayload)
	// Nobody else's key will do.
	mallory, _ := testkit.NewAccount(t, s.URL, "alice")
	mallory.Acc.ID, mallory.Acc.List = a.ID, a.List
	put(p, mallory.Acc.Next(t, nil, p.Entry(true))).Want(t, 401, wire.CodeSignatureInvalid)

	// Removing the computer takes everything of it along, and it knows why it
	// is refused.
	put(p, next).Want(t, 204, "")
	a.Accept(t, next)
	pc.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
	testkit.Get(t, bundle).Want(t, 404, wire.CodeDeviceUnknown)
	if n := s.Count(t, `SELECT count(*) FROM manifest_prekeys WHERE device_id = 2`); n != 0 {
		t.Errorf("%d prekeys of the removed device are left", n)
	}
	// Its id is never given out again.
	again := testkit.NewDevice(t, s.URL, a, 2)
	put(p, a.Next(t, nil, p.Entry(true), again.Entry(false)), again.Rec).Want(t, 400, wire.CodeInvalidPayload)
	put(p, a.Next(t, func(l *account.List) { l.NextDeviceID = 2 }, p.Entry(true))).Want(t, 400, wire.CodeInvalidPayload)
	// After a restored backup the phone is further on than the server (§14.2).
	put(p, a.Next(t, func(l *account.List) { l.Version += 999 }, p.Entry(true))).Want(t, 204, "")
}

func TestDeviceLimit(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.MaxDevices = 2 })
	p := testkit.Register(t, s.URL, "alice")
	b, c := testkit.NewDevice(t, s.URL, p.Acc, 2), testkit.NewDevice(t, s.URL, p.Acc, 3)
	l := p.Acc.Next(t, nil, p.Entry(true), b.Entry(false), c.Entry(false))
	p.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{b.Rec, c.Rec}}).
		Want(t, 409, wire.CodeDeviceLimitReached)
	phone := testkit.NewDevice(t, s.URL, p.Acc, 4)
	body := restoreBody(p.Acc.Next(t, nil, b.Entry(false), c.Entry(false), phone.Entry(true)))
	body.Record, body.SignedManifest, body.Records = phone.Rec, phone.Manifest(1), []wire.Bytes{b.Rec, c.Rec}
	phone.Call(http.MethodPost, "/v2/account/restore", body).Want(t, 409, wire.CodeDeviceLimitReached)
}

// Two lists with the same version race; exactly one may win, and the stored
// devices must be the ones it names.
func TestConcurrentLists(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	p := testkit.Register(t, s.URL, "alice")
	const n = 6
	var wg sync.WaitGroup
	status := make([]int, n)
	for i := range n {
		d := testkit.NewDevice(t, s.URL, p.Acc, 2)
		in := &wire.PutDeviceList{V: wire.Version, SignedList: p.Acc.Next(t, nil, p.Entry(true), d.Entry(false)), Records: []wire.Bytes{d.Rec}}
		wg.Go(func() { status[i] = p.Call(http.MethodPut, "/v2/device-list", in).Status })
	}
	wg.Wait()
	won := 0
	for _, st := range status {
		if st == 204 {
			won++
		} else if st != 409 {
			t.Errorf("unexpected status %d", st)
		}
	}
	if won != 1 {
		t.Fatalf("%d lists won", won)
	}
	v, _ := verifyIdentity(t, p.Acc, testkit.Get(t, s.URL+"/v2/users/alice"), nil)
	if len(v.Devices) != 2 {
		t.Fatalf("%d devices are served, want 2", len(v.Devices))
	}
}

func TestPrekeys(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	path := s.URL + "/v2/identity/" + d.Acc.ID.String() + "/devices/1/bundle"
	fetch := func() *wire.Bundle {
		t.Helper()
		var b wire.Bundle
		testkit.Get(t, path).Want(t, 200, "").JSON(t, &b)
		return &b
	}
	put := func(m wire.SignedManifest) *testkit.Response {
		return d.Call(http.MethodPut, "/v2/devices/self/prekeys", &wire.PutPrekeys{V: wire.Version, SignedManifest: m})
	}
	yesterday := func() {
		s.Exec(t, `UPDATE manifest_prekeys SET issued_on = issued_on - 1`)
	}

	// Everybody gets the same key on one day, and another one on the next.
	ids := map[uint32]bool{}
	for range 3 { // the registration came with three keys
		first := fetch()
		if first.OneTime == nil || ids[first.OneTime.ID] {
			t.Fatalf("no fresh key: %+v", first.OneTime)
		}
		if again := fetch(); again.OneTime.ID != first.OneTime.ID {
			t.Fatal("two people got different keys on one day")
		}
		ids[first.OneTime.ID] = true
		yesterday()
	}
	if b := fetch(); b.OneTime != nil {
		t.Fatal("a key was handed out twice")
	}

	// A new manifest replaces the whole pool.
	m2 := d.Manifest(2)
	put(m2).Want(t, 204, "")
	got := fetch()
	if !bytes.Equal(got.Manifest, m2.Manifest) || got.OneTime == nil {
		t.Fatal("the new manifest is not served")
	}
	if n := s.Count(t, `SELECT count(*) FROM manifest_prekeys`); n != 2 {
		t.Fatalf("pool has %d keys", n)
	}
	// Repeating the upload does not bring spent keys back.
	yesterday()
	second := fetch()
	put(m2).Want(t, 204, "")
	yesterday()
	if b := fetch(); b.OneTime != nil || second.OneTime.ID == got.OneTime.ID {
		t.Fatal("a repeated upload refilled the pool")
	}
	// The id grows.
	older := testkit.NewDevice(t, s.URL, d.Acc, 1)
	older.Keys = d.Keys
	put(older.Manifest(2)).Want(t, 409, wire.CodeConflict)

	// Another device cannot upload for this one.
	bob := testkit.Register(t, s.URL, "bob")
	bob.Call(http.MethodPut, "/v2/devices/self/prekeys", &wire.PutPrekeys{V: wire.Version, SignedManifest: d.Manifest(1)}).
		Want(t, 401, wire.CodeSignatureInvalid)
}

func TestConcurrentBundlesShareOneKey(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	var wg sync.WaitGroup
	got := make([]uint32, 12)
	for i := range got {
		wg.Go(func() {
			var b wire.Bundle
			testkit.Get(t, s.URL+"/v2/identity/"+d.Acc.ID.String()+"/devices/1/bundle").JSON(t, &b)
			if b.OneTime != nil {
				got[i] = b.OneTime.ID
			}
		})
	}
	wg.Wait()
	for _, id := range got {
		if id == 0 || id != got[0] {
			t.Fatalf("keys differ: %v", got)
		}
	}
}

func TestTokenVersions(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	intro := func(tok []byte, ver uint32) *testkit.Response {
		return d.Call(http.MethodPut, "/v2/account/intro-token", &wire.PutIntroToken{V: wire.Version, Token: tok, Ver: ver})
	}
	contact := func(hash []byte, ver uint32, stop bool) *testkit.Response {
		return d.Call(http.MethodPut, "/v2/account/contact-token", &wire.PutContactToken{V: wire.Version, Hash: hash, Ver: ver, StopPrevious: stop})
	}
	t2 := testkit.Random(32)
	intro(t2[:16], 2).Want(t, 400, wire.CodeInvalidPayload)
	intro(t2, 2).Want(t, 204, "")
	intro(t2, 2).Want(t, 204, "")
	intro(testkit.Random(32), 2).Want(t, 409, wire.CodeConflict)

	h2, h3 := testkit.Random(32), testkit.Random(32)
	contact(h2, 1, false).Want(t, 409, wire.CodeConflict)
	contact(h2, 2, false).Want(t, 204, "")
	contact(h2, 2, false).Want(t, 204, "")
	contact(h3, 3, false).Want(t, 204, "")
	old := func() int {
		return s.Count(t, `SELECT count(*) FROM old_contact_tokens WHERE valid_until > now() + interval '6 days'`)
	}
	if old() != 2 {
		t.Fatalf("%d old tokens overlap, want 2", old())
	}
	contact(h3, 3, true).Want(t, 204, "") // "stop now" on a repeat
	if old() != 0 {
		t.Fatal("stop_previous left old tokens valid")
	}

	// After a restored backup a device skips versions (§14.2), but not so many
	// that a mistake could use them up.
	h4 := testkit.Random(32)
	intro(t2, 1003).Want(t, 409, wire.CodeConflict)
	intro(t2, 1002).Want(t, 204, "")
	intro(t2, 1001).Want(t, 409, wire.CodeConflict)
	contact(h4, 1004, false).Want(t, 409, wire.CodeConflict)
	contact(h4, 1003, false).Want(t, 204, "")
	contact(h4, 1002, false).Want(t, 409, wire.CodeConflict)
	// The token before a jump stays valid like any other.
	if old() != 1 {
		t.Errorf("%d old tokens overlap after a jump, want 1", old())
	}
	for ver := uint32(1004); ver < 1030; ver += 2 {
		h4 = testkit.Random(32)
		contact(h4, ver, false).Want(t, 204, "")
	}
	for ver := uint32(1030); ver < 1040; ver++ {
		h4 = testkit.Random(32)
		contact(h4, ver, false).Want(t, 204, "")
	}
	if old() != 16 || s.Count(t, `SELECT min(ver) FROM old_contact_tokens`) != 1016 {
		t.Errorf("%d old tokens, want the newest 16", old())
	}

	var st wire.AccountState
	d.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 200, "").JSON(t, &st)
	if st.IntroTokenVer != 1002 || st.ContactTokenVer != 1039 || st.ListVersion != 1 || st.Username != "alice" || st.ManifestID != 1 {
		t.Fatalf("state: %+v", st)
	}
	fp, err := account.AccountFingerprint(d.Acc.ID, d.Acc.AIK.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	list := account.ListHash(d.Acc.RawList)
	if !bytes.Equal(st.AccountFP, fp[:]) || !bytes.Equal(st.ListHash, list[:]) ||
		!bytes.Equal(st.IntroTokenHash, testkit.Hash(t2)) || !bytes.Equal(st.ContactTokenHash, h4) {
		t.Fatalf("hashes: %+v", st)
	}
}

func TestStartCounter(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	for _, step := range []struct {
		query string
		want  uint64
	}{{"?start=1", 0}, {"?start=5", 1}, {"", 5}, {"?start=3", 5}, {"?start=6", 5}, {"", 6}} {
		var st wire.AccountState
		d.Call(http.MethodGet, "/v2/account/state"+step.query, nil).Want(t, 200, "").JSON(t, &st)
		if st.StartCounter != step.want {
			t.Fatalf("%q: got %d, want %d", step.query, st.StartCounter, step.want)
		}
	}
	d.Call(http.MethodGet, "/v2/account/state?start=-1", nil).Want(t, 400, wire.CodeInvalidPayload)
	d.Call(http.MethodGet, "/v2/account/state?start=9223372036854775808", nil).Want(t, 400, wire.CodeInvalidPayload)
}

func restoreBody(l wire.SignedList) *wire.Restore {
	return &wire.Restore{V: wire.Version, SignedList: l}
}

func TestRestoreOnLinkedDevice(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	p := testkit.Register(t, s.URL, "alice")
	a := p.Acc
	pc, tablet := testkit.NewDevice(t, s.URL, a, 2), testkit.NewDevice(t, s.URL, a, 3)
	l := a.Next(t, nil, p.Entry(true), pc.Entry(false), tablet.Entry(false))
	p.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec, tablet.Rec}}).Want(t, 204, "")
	a.Accept(t, l)
	restore := func(by *testkit.Device, l wire.SignedList) *testkit.Response {
		return by.Call(http.MethodPost, "/v2/account/restore", restoreBody(l))
	}

	restore(pc, a.Next(t, nil, p.Entry(false), pc.Entry(true))).Want(t, 400, wire.CodeInvalidPayload) // the old primary stays
	restore(pc, a.Next(t, nil, tablet.Entry(true))).Want(t, 400, wire.CodeInvalidPayload)             // somebody else becomes it
	stranger := testkit.NewDevice(t, s.URL, a, 4)
	restore(stranger, a.Next(t, nil, stranger.Entry(true))).Want(t, 404, wire.CodeDeviceUnknown)
	// Without the account key there is no restore.
	mallory, _ := testkit.NewAccount(t, s.URL, "alice")
	mallory.Acc.ID, mallory.Acc.List = a.ID, a.List
	restore(pc, mallory.Acc.Next(t, nil, pc.Entry(true), tablet.Entry(false))).Want(t, 401, wire.CodeSignatureInvalid)

	// The user may drop other linked devices in the same step.
	l = a.Next(t, nil, pc.Entry(true))
	restore(pc, l).Want(t, 204, "")
	restore(pc, l).Want(t, 204, "")
	for _, gone := range []*testkit.Device{p, tablet} {
		gone.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
	}
	a.Accept(t, l)
	pc.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: a.Next(t, nil, pc.Entry(true))}).Want(t, 204, "")
}

func TestRestoreOnFreshInstallation(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	p := testkit.Register(t, s.URL, "alice")
	a := p.Acc
	pc := testkit.NewDevice(t, s.URL, a, 2)
	l := a.Next(t, nil, p.Entry(true), pc.Entry(false))
	p.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}).Want(t, 204, "")
	a.Accept(t, l)

	phone := testkit.NewDevice(t, s.URL, a, 3)
	in := restoreBody(a.Next(t, nil, pc.Entry(false), phone.Entry(true)))
	in.Record = phone.Rec
	phone.Call(http.MethodPost, "/v2/account/restore", in).Want(t, 401, wire.CodeSignatureInvalid) // no manifest
	in.SignedManifest = phone.Manifest(2)
	phone.Call(http.MethodPost, "/v2/account/restore", in).Want(t, 204, "")
	phone.Call(http.MethodPost, "/v2/account/restore", in).Want(t, 204, "")

	testkit.Get(t, s.URL+"/v2/identity/"+a.ID.String()+"/devices/3/bundle").Want(t, 200, "")
	pc.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 200, "")
	p.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
	v, _ := verifyIdentity(t, a, testkit.Get(t, s.URL+"/v2/users/alice"), a.AIK.PublicKey())
	if v.List.Primary() != 3 || v.KeyChanged {
		t.Fatalf("primary %d, key changed %v", v.List.Primary(), v.KeyChanged)
	}
}

func TestDeleteAccount(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	p := testkit.Register(t, s.URL, "alice")
	a := p.Acc
	foreign, err := cryptocore.GenerateCompositeKey()
	if err != nil {
		t.Fatal(err)
	}
	p.Call(http.MethodDelete, "/v2/account", a.DeleteStatement(t, foreign, time.Now())).Want(t, 401, wire.CodeSignatureInvalid)
	p.Call(http.MethodDelete, "/v2/account", a.DeleteStatement(t, a.AIK, time.Now().Add(-time.Hour))).Want(t, 401, wire.CodeTimestampOutOfWindow)
	good := a.DeleteStatement(t, a.AIK, time.Now())
	p.Call(http.MethodDelete, "/v2/account", good).Want(t, 204, "")

	// The other devices get the signed statement and can check it themselves.
	r := p.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
	var e struct {
		Deleted wire.DeleteStatement `json:"account_deleted"`
	}
	r.JSON(t, &e)
	if err := account.VerifyDelete(a.AIK.PublicKey(), a.ID, e.Deleted.TimestampMs, e.Deleted.Sig); err != nil {
		t.Fatalf("no valid statement in %s", r.Body)
	}
	testkit.Get(t, s.URL+"/v2/users/alice").Want(t, 404, wire.CodeUserNotFound)
	testkit.Get(t, s.URL+"/v2/identity/"+a.ID.String()).Want(t, 404, wire.CodeUserNotFound)
	for _, table := range []string{"accounts", "account_devices", "manifest_prekeys", "old_contact_tokens"} {
		if n := s.Count(t, `SELECT count(*) FROM `+table); n != 0 {
			t.Errorf("%d rows left in %s", n, table)
		}
	}

	// The name is held for a while, the id for good.
	d, in := testkit.NewAccount(t, s.URL, "alice")
	testkit.SolvePow(t, s.URL, in)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 409, wire.CodeUsernameTaken)
	s.Exec(t, `UPDATE username_reservations SET until = now() - interval '1 second'`)
	testkit.SolvePow(t, s.URL, in)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 201, "")

	p.Acc.Username, p.Acc.List.Username, p.Acc.List.Version = "alice2", "alice2", 0
	reuse := &wire.CreateAccount{
		V: wire.Version, Username: "alice2", AIK: a.AIK.PublicKey(), Record: p.Rec, IntroToken: testkit.Random(32),
		SignedList: a.Next(t, nil, p.Entry(true)), SignedManifest: p.Manifest(1),
	}
	reuse.ContactToken.Hash, reuse.ContactToken.Ver = testkit.Random(32), 1
	testkit.SolvePow(t, s.URL, reuse)
	p.Call(http.MethodPost, "/v2/accounts", reuse).Want(t, 409, wire.CodeConflict)
}

func TestLimits(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.LookupsPerHour = 3 })
	for range 3 {
		testkit.Get(t, s.URL+"/v2/users/nobody").Want(t, 404, wire.CodeUserNotFound)
	}
	r := testkit.Get(t, s.URL+"/v2/users/nobody").Want(t, 429, wire.CodeRateLimited)
	if r.Header.Get("Retry-After") != "1200" {
		t.Errorf("Retry-After = %q", r.Header.Get("Retry-After"))
	}
	// Without a configured proxy the header does not give anybody a new address.
	testkit.Do(t, http.MethodGet, s.URL+"/v2/users/nobody", http.Header{"X-Forwarded-For": {"198.51.100.7"}}, nil).
		Want(t, 429, wire.CodeRateLimited)
	// Other kinds of lookup have their own allowance.
	testkit.Get(t, s.URL+"/v2/identity/x").Want(t, 404, wire.CodeUserNotFound)

	d := testkit.Register(t, s.URL, "alice")
	big := bytes.Repeat([]byte(" "), 300<<10)
	testkit.Do(t, http.MethodPut, s.URL+"/v2/device-list", d.Sign(http.MethodPut, "/v2/device-list", big), big).
		Want(t, 413, wire.CodePayloadTooLarge)
}
