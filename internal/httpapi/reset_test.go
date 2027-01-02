package httpapi_test

import (
	"bytes"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"
	"github.com/quietly-messenger/quietly-crypto/cryptocore"

	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// newCode returns a recovery code and the account key it stands for.
func newCode(t *testing.T) ([]byte, *cryptocore.CompositePrivateKey) {
	t.Helper()
	code := testkit.Random(account.RecoveryCodeSize)
	key, err := account.KeyFromRecoveryCode(code)
	if err != nil {
		t.Fatal(err)
	}
	return code, key
}

// prepareReset builds a reset of an account to a new key, and the account and
// device that exist after it.
func prepareReset(t *testing.T, old *testkit.Account, url string, key *cryptocore.CompositePrivateKey) (*testkit.Device, *wire.Reset) {
	t.Helper()
	a := *old
	a.AIK, a.IntroToken, a.Contact = key, testkit.Random(32), testkit.Random(32)
	d := testkit.NewDevice(t, url, &a, old.List.NextDeviceID)
	in := &wire.Reset{V: wire.Version, Record: d.Rec, IntroToken: a.IntroToken, SignedManifest: d.Manifest(2)}
	in.SignedList = a.Next(t, nil, d.Entry(true))
	in.ContactToken.Hash = testkit.Hash(a.Contact)
	st, err := account.SignReset(old.AIK, a.ID, key.PublicKey(), in.List)
	if err != nil {
		t.Fatal(err)
	}
	in.Reset = wire.ResetStatement{Statement: st.Statement, Sig: st.Signature}
	a.Accept(t, in.SignedList)
	return d, in
}

func sendReset(d *testkit.Device, in *wire.Reset) *testkit.Response {
	return d.Call(http.MethodPost, "/v2/account/reset", in)
}

func TestReset(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	phone := testkit.Register(t, s.URL, "alice")
	old := phone.Acc
	pc := testkit.NewDevice(t, s.URL, old, 2)
	l := old.Next(t, nil, phone.Entry(true), pc.Entry(false))
	phone.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}).Want(t, 204, "")
	old.Accept(t, l)
	// Two contact tokens are valid before the reset.
	overlap := old.Contact
	old.Contact = testkit.Random(32)
	phone.Call(http.MethodPut, "/v2/account/contact-token", &wire.PutContactToken{V: wire.Version, Hash: testkit.Hash(old.Contact), Ver: 2}).Want(t, 204, "")
	sock, token := wakeSocket(t, phone)
	live := pc.Connect()
	testkit.To(pc, 4096).Send(t, s.URL).Want(t, 202, "")
	live.Next("message")

	_, key := newCode(t)
	fresh, in := prepareReset(t, old, s.URL, key)
	var done wire.ResetDone
	sendReset(fresh, in).Want(t, 200, "").JSON(t, &done)
	if done.IntroTokenVer != 101 || done.ContactTokenVer != 102 { // 100 after the stored ones (§3.6)
		t.Errorf("token versions %+v", done)
	}
	sendReset(fresh, in).Want(t, 200, "") // the answer may have been lost

	// Everything of the old identity is over.
	live.WaitClosed()
	sock.WaitClosed()
	if again, _ := testkit.DialWake(t, s.URL, token); again != nil {
		t.Error("the old wake token works")
	}
	for _, d := range []*testkit.Device{phone, pc} {
		d.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
	}
	for name, tok := range map[string][]byte{"contact": old.Contact, "overlapping contact": overlap, "intro": old.IntroToken} {
		m := testkit.To(fresh, 4096)
		m.Token = tok
		if r := m.Send(t, s.URL); r.Code() != wire.CodeDeliveryRejected {
			t.Errorf("the old %s token: %d %s", name, r.Status, r.Code())
		}
	}
	if n := s.Count(t, `SELECT count(*) FROM envelopes`); n != 0 {
		t.Errorf("%d messages for old devices left", n)
	}
	// The old key cannot change anything any more.
	late := testkit.NewDevice(t, s.URL, old, 4)
	restore := restoreBody(fresh.Acc.Next(t, nil, late.Entry(true)))
	old.List = fresh.Acc.List
	restore.SignedList = old.Next(t, nil, late.Entry(true))
	restore.Record, restore.SignedManifest = late.Rec, late.Manifest(1)
	late.Call(http.MethodPost, "/v2/account/restore", restore).Want(t, 401, wire.CodeSignatureInvalid)
	_, thief := newCode(t)
	d, again := prepareReset(t, old, s.URL, thief)
	sendReset(d, again).Want(t, 409, wire.CodeListConflict)

	// The new device works.
	testkit.To(fresh, 4096).Send(t, s.URL).Want(t, 202, "")
	testkit.Intro(t, fresh, 4096).Send(t, s.URL).Want(t, 202, "")
	if got := fresh.Fetch(); len(got.Messages) != 2 {
		t.Errorf("%d messages", len(got.Messages))
	}
	fresh.Call(http.MethodPut, "/v2/account/contact-token", &wire.PutContactToken{V: wire.Version, Hash: testkit.Random(32), Ver: 103}).Want(t, 204, "")
}

func TestResetRefusals(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	phone := testkit.Register(t, s.URL, "alice")
	_, key := newCode(t)

	// Somebody who does not hold the old key.
	mallory := *phone.Acc
	_, mallory.AIK = newCode(t)
	d, in := prepareReset(t, &mallory, s.URL, key)
	sendReset(d, in).Want(t, 409, wire.CodeListConflict)
	d, in = prepareReset(t, phone.Acc, s.URL, key)
	_, forged := prepareReset(t, &mallory, s.URL, key)
	good := in.Reset
	in.Reset.Sig = forged.Reset.Sig
	sendReset(d, in).Want(t, 401, wire.CodeSignatureInvalid)
	in.Reset = good

	// The old key signed for one list, and only that one counts.
	swapped := *in
	swapped.SignedList = d.Acc.Next(t, func(l *account.List) { l.Version-- }, d.Entry(true))
	sendReset(d, &swapped).Want(t, 400, wire.CodeInvalidPayload)
	// Another device cannot send it.
	other := testkit.NewDevice(t, s.URL, d.Acc, 2)
	sendReset(other, in).Want(t, 401, wire.CodeSignatureInvalid)
	short := *in
	short.IntroToken = nil
	sendReset(d, &short).Want(t, 400, wire.CodeInvalidPayload)
	bare := *in
	bare.SignedManifest = wire.SignedManifest{}
	sendReset(d, &bare).Want(t, 401, wire.CodeSignatureInvalid)

	phone.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 200, "")
	sendReset(d, in).Want(t, 200, "")
	// No way back to a key that was given up.
	back, in := prepareReset(t, d.Acc, s.URL, phone.Acc.AIK)
	sendReset(back, in).Want(t, 400, wire.CodeInvalidPayload)
}

// A reset and a change of the device list at the same time: one of them wins,
// and the stored state belongs together.
func TestConcurrentResets(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	phone := testkit.Register(t, s.URL, "alice")
	var wg sync.WaitGroup
	var won, listed atomic.Int32
	for range 4 {
		_, key := newCode(t)
		d, in := prepareReset(t, phone.Acc, s.URL, key)
		wg.Go(func() {
			if sendReset(d, in).Status == 200 {
				won.Add(1)
			}
		})
	}
	pc := testkit.NewDevice(t, s.URL, phone.Acc, 2)
	list := &wire.PutDeviceList{V: wire.Version, SignedList: phone.Acc.Next(t, nil, phone.Entry(true), pc.Entry(false)), Records: []wire.Bytes{pc.Rec}}
	wg.Go(func() {
		if phone.Call(http.MethodPut, "/v2/device-list", list).Status == 204 {
			listed.Add(1)
		}
	})
	wg.Wait()
	// A reset may follow the list, but not the other way round.
	if won.Load() != 1 || listed.Load() > 1 {
		t.Errorf("%d resets and %d lists succeeded", won.Load(), listed.Load())
	}
	verifyIdentity(t, phone.Acc, testkit.Get(t, s.URL+"/v2/users/alice"), phone.Acc.AIK.PublicKey())
}

// A fresh installation knows only the username and a recovery code. To tell a
// code that was replaced from one of somebody else, it needs the whole history
// of account keys from the lookup by username (§3.5), and a contact needs it to
// follow the chain from any key it has pinned.
func TestLookupsReturnTheWholeKeyHistory(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	code0, key0 := newCode(t)
	phone, reg := testkit.NewAccount(t, s.URL, "alice")
	// Register with a key that comes from a code.
	phone.Acc.AIK = key0
	id, err := account.DeriveUserID(key0.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	phone.Acc.ID = id
	phone = testkit.NewDevice(t, s.URL, phone.Acc, 1)
	phone.Acc.List.UserID, phone.Acc.List.Version = id, 0
	reg.AIK, reg.Record, reg.SignedManifest = key0.PublicKey(), phone.Rec, phone.Manifest(1)
	reg.SignedList = phone.Acc.Next(t, nil, phone.Entry(true))
	testkit.SolvePow(t, s.URL, reg)
	phone.Call(http.MethodPost, "/v2/accounts", reg).Want(t, 201, "")
	phone.Acc.Accept(t, reg.SignedList)

	codes, keys := [][]byte{code0}, [][]byte{key0.PublicKey()}
	cur := phone
	for range 3 {
		code, key := newCode(t)
		next, in := prepareReset(t, cur.Acc, s.URL, key)
		sendReset(next, in).Want(t, 200, "")
		codes, keys, cur = append(codes, code), append(keys, key.PublicKey()), next
	}

	byName := testkit.Get(t, s.URL+"/v2/users/alice")
	byID := testkit.Get(t, s.URL+"/v2/identity/"+cur.Acc.ID.String())
	if !bytes.Equal(byName.Body, byID.Body) {
		t.Error("the two lookups differ")
	}
	_, raw := verifyIdentity(t, cur.Acc, byName, nil)
	if len(raw.Resets) != 3 {
		t.Fatalf("%d resets, want 3", len(raw.Resets))
	}
	for i, r := range raw.Resets {
		st, err := account.ParseReset(r.Statement)
		if err != nil || !bytes.Equal(st.OldKey, keys[i]) || !bytes.Equal(st.NewKey, keys[i+1]) {
			t.Errorf("reset %d is not the change from key %d to key %d", i, i, i+1)
		}
	}
	for i, pinned := range keys {
		v, _ := verifyIdentity(t, cur.Acc, byName, pinned)
		if v.KeyChanged != (i < 3) {
			t.Errorf("pinned key %d: changed %v", i, v.KeyChanged)
		}
	}

	query := &account.IdentityQuery{
		UserID: cur.Acc.ID, Host: cur.Acc.Host, Username: "alice", Key: raw.AIK, List: raw.List, ListSig: raw.Sig,
		Records: [][]byte{raw.Records[0]},
	}
	for _, r := range raw.Resets {
		query.Resets = append(query.Resets, account.SignedReset{Statement: r.Statement, Signature: r.Sig})
	}
	for i, code := range codes {
		want := account.RecoveryReplaced
		if i == 3 {
			want = account.RecoveryCurrent
		}
		if got, _, _, err := account.CheckRecoveryCode(code, query); err != nil || got != want {
			t.Errorf("code %d: %v %v, want %v", i, got, err, want)
		}
	}
	stranger, _ := newCode(t)
	if got, _, _, _ := account.CheckRecoveryCode(stranger, query); got != account.RecoveryForeign {
		t.Errorf("foreign code: %v", got)
	}

	// Restore with the newest code works, with an older one it does not.
	for i, key := range []int{2, 3} {
		k, err := account.KeyFromRecoveryCode(codes[key])
		if err != nil {
			t.Fatal(err)
		}
		a := *cur.Acc
		a.AIK = k
		d := testkit.NewDevice(t, s.URL, &a, a.List.NextDeviceID)
		in := restoreBody(a.Next(t, nil, d.Entry(true)))
		in.Record, in.SignedManifest = d.Rec, d.Manifest(1)
		r := d.Call(http.MethodPost, "/v2/account/restore", in)
		if i == 0 {
			r.Want(t, 401, wire.CodeSignatureInvalid)
		} else {
			r.Want(t, 204, "")
		}
	}
}

// A device that slept through a reset and then a deletion can still check who
// deleted the account, from the key that it has pinned.
func TestDeletionAfterAReset(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	phone := testkit.Register(t, s.URL, "alice")
	_, key := newCode(t)
	next, in := prepareReset(t, phone.Acc, s.URL, key)
	sendReset(next, in).Want(t, 200, "")
	next.DeleteAccount().Want(t, 204, "")

	r := phone.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
	var e struct {
		Deleted wire.AccountDeleted `json:"account_deleted"`
	}
	r.JSON(t, &e)
	var chain []account.SignedReset
	for _, x := range e.Deleted.Resets {
		chain = append(chain, account.SignedReset{Statement: x.Statement, Signature: x.Sig})
	}
	pinned := phone.Acc.AIK.PublicKey()
	if err := account.VerifyKeyChain(phone.Acc.ID, pinned, key.PublicKey(), chain); err != nil {
		t.Fatalf("no chain from the pinned key: %v", err)
	}
	if err := account.VerifyDelete(key.PublicKey(), phone.Acc.ID, e.Deleted.TimestampMs, e.Deleted.Sig); err != nil {
		t.Errorf("the statement does not verify: %v", err)
	}
}

// Whoever has an infected linked device cannot use up the versions of the
// tokens, so that the owner could not reset the account.
func TestResetAtTheLastVersion(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	s.Exec(t, `UPDATE accounts SET intro_token_ver = 4294967290, contact_token_ver = 4294967290`)
	_, key := newCode(t)
	fresh, in := prepareReset(t, d.Acc, s.URL, key)
	sendReset(fresh, in).Want(t, 200, "")
}
