package httpapi_test

import (
	"net/http"
	"reflect"
	"sync"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// repairable is an account with a history that the server has forgotten: two
// resets, a restore on another phone and a linked PC came after the backup.
type repairable struct {
	s         *testkit.Server
	back      func() // sets the database back
	first     *testkit.Device
	phone, pc *testkit.Device
	resets    []wire.ResetStatement
	want      *wire.AccountState
}

// call is what the phone sends to repair the account (§14.2).
func (r *repairable) call() *wire.Restore {
	a := r.phone.Acc
	return &wire.Restore{
		V: wire.Version, SignedList: wire.SignedList{List: a.RawList, Sig: a.ListSig},
		Records: []wire.Bytes{r.phone.Rec, r.pc.Rec}, Resets: r.resets,
		IntroToken:   &wire.IntroToken{Token: a.IntroToken, Ver: r.want.IntroTokenVer},
		ContactToken: &wire.ContactToken{Hash: testkit.Hash(a.Contact), Ver: r.want.ContactTokenVer},
	}
}

func (r *repairable) send(d *testkit.Device, in *wire.Restore) *testkit.Response {
	return d.Call(http.MethodPost, "/v2/account/restore", in)
}

func newRepairable(t *testing.T, journal bool) *repairable {
	t.Helper()
	s := testkit.Start(t, func(c *settings.Settings) {
		if !journal {
			c.JournalFile = ""
		}
	})
	r := &repairable{s: s, first: testkit.Register(t, s.URL, "alice")}
	restore := s.Backup(t)
	r.back = restore

	d := r.first
	for range 2 {
		_, key := newCode(t)
		next, in := prepareReset(t, d.Acc, s.URL, key)
		sendReset(next, in).Want(t, 200, "")
		r.resets = append(r.resets, in.Reset)
		d = next
	}
	// As a fresh installation does it (§3.5).
	a := d.Acc
	r.phone = testkit.NewDevice(t, s.URL, a, a.List.NextDeviceID+150)
	body := restoreBody(a.Next(t, func(l *account.List) { l.Version, l.NextDeviceID = 29_980_000, r.phone.ID+1 }, r.phone.Entry(true)))
	body.Record, body.SignedManifest = r.phone.Rec, r.phone.Manifest(1)
	r.send(r.phone, body).Want(t, 204, "")
	a.Accept(t, body.SignedList)
	r.pc = testkit.NewDevice(t, s.URL, a, r.phone.ID+1)
	l := a.Next(t, nil, r.phone.Entry(true), r.pc.Entry(false))
	r.phone.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{r.pc.Rec}}).Want(t, 204, "")
	a.Accept(t, l)
	r.want = state(t, r.phone)
	return r
}

// check compares everything but the manifest, which the devices upload again.
func (r *repairable) check(t *testing.T) {
	t.Helper()
	got, want := state(t, r.phone), *r.want
	got.ManifestID, want.ManifestID = 0, 0
	if !reflect.DeepEqual(got, &want) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// Without a journal, the phone repairs its account with one call, although
// nobody has the keys of the phone in between any more.
func TestRepairAfterTheServerWentBack(t *testing.T) {
	t.Parallel()
	r := newRepairable(t, false)
	oldWake := testkit.Random(32)
	r.back()
	restart(t, r.s)
	r.first.PutWake(oldWake).Want(t, 204, "")
	testkit.To(r.first, 4096).Send(t, r.s.URL).Want(t, 202, "")
	if g := r.phone.Call(http.MethodGet, "/v2/account/state", nil); g.Status == 200 {
		t.Fatal("the server has not forgotten")
	}

	for name, c := range map[string]struct {
		change func(*wire.Restore)
		status int
		code   wire.Code
	}{
		"no resets":           {func(in *wire.Restore) { in.Resets = nil }, 401, wire.CodeSignatureInvalid},
		"first reset missing": {func(in *wire.Restore) { in.Resets = in.Resets[1:] }, 409, wire.CodeListConflict},
		"last reset missing":  {func(in *wire.Restore) { in.Resets = in.Resets[:1] }, 401, wire.CodeSignatureInvalid},
		"wrong order":         {func(in *wire.Restore) { in.Resets = []wire.ResetStatement{in.Resets[1], in.Resets[0]} }, 409, wire.CodeListConflict},
		"unsigned first reset": {func(in *wire.Restore) {
			in.Resets = []wire.ResetStatement{{Statement: in.Resets[0].Statement, Sig: in.Resets[1].Sig}, in.Resets[1]}
		}, 401, wire.CodeSignatureInvalid},
		"unsigned last reset": {func(in *wire.Restore) {
			in.Resets = []wire.ResetStatement{in.Resets[0], {Statement: in.Resets[1].Statement, Sig: in.Resets[0].Sig}}
		}, 401, wire.CodeSignatureInvalid},
		"PC's record missing": {func(in *wire.Restore) { in.Records = in.Records[:1] }, 400, wire.CodeInvalidPayload},
		"own record missing":  {func(in *wire.Restore) { in.Records = in.Records[1:] }, 404, wire.CodeDeviceUnknown},
		"no intro token":      {func(in *wire.Restore) { in.IntroToken = nil }, 400, wire.CodeInvalidPayload},
		"no contact token":    {func(in *wire.Restore) { in.ContactToken = nil }, 400, wire.CodeInvalidPayload},
		"intro version 0":     {func(in *wire.Restore) { in.IntroToken.Ver = 0 }, 400, wire.CodeInvalidPayload},
		"short intro token":   {func(in *wire.Restore) { in.IntroToken.Token = in.IntroToken.Token[:31] }, 400, wire.CodeInvalidPayload},
		"short contact hash":  {func(in *wire.Restore) { in.ContactToken.Hash = in.ContactToken.Hash[:31] }, 400, wire.CodeInvalidPayload},
		"contact version 0":   {func(in *wire.Restore) { in.ContactToken.Ver = 0 }, 400, wire.CodeInvalidPayload},
	} {
		in := r.call()
		c.change(in)
		if got := r.send(r.phone, in); got.Status != c.status || got.Code() != c.code {
			t.Errorf("%s: %d %s, want %d %s", name, got.Status, got.Code(), c.status, c.code)
		}
	}
	// All of it is public. Only the phone may send it.
	if got := r.send(r.pc, r.call()); got.Code() != wire.CodeInvalidPayload {
		t.Errorf("the PC: %d %s", got.Status, got.Code())
	}
	if n := r.s.Count(t, `SELECT count(*) FROM identity_resets`); n != 0 {
		t.Fatalf("%d resets were stored", n)
	}

	// The same call several times at once, and once more later.
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() { r.send(r.phone, r.call()).Want(t, 204, "") })
	}
	wg.Wait()
	r.check(t)
	r.send(r.phone, r.call()).Want(t, 204, "")
	r.check(t)
	verifyIdentity(t, r.phone.Acc, testkit.Get(t, r.s.URL+"/v2/users/alice"), r.first.Acc.AIK.PublicKey())

	// Nothing of the old key is left.
	r.first.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
	if again, _ := testkit.DialWake(t, r.s.URL, oldWake); again != nil {
		t.Error("the old wake token works")
	}
	if n := r.s.Count(t, `SELECT count(*) FROM envelopes`); n != 0 {
		t.Errorf("%d messages for the old phone", n)
	}
	// Every device uploads prekeys, and then all is as before.
	for _, d := range []*testkit.Device{r.phone, r.pc} {
		bundle := r.s.URL + "/v2/identity/" + d.Acc.ID.String() + "/devices/" + itoa(d.ID) + "/bundle"
		testkit.Get(t, bundle).Want(t, 409, wire.CodeDeviceNotReady)
		d.Call(http.MethodPut, "/v2/devices/self/prekeys", &wire.PutPrekeys{V: wire.Version, SignedManifest: d.Manifest(1)}).Want(t, 204, "")
		testkit.Get(t, bundle).Want(t, 200, "")
	}
	testkit.To(r.pc, 4096).Send(t, r.s.URL).Want(t, 202, "")
	l := r.phone.Acc.Next(t, nil, r.phone.Entry(true))
	r.phone.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l}).Want(t, 204, "")
}

// A removed phone cannot bring itself back with public data, neither at the
// server as it is nor after the server went back.
func TestRemovedPhoneCannotRepair(t *testing.T) {
	t.Parallel()
	r := newRepairable(t, false)
	old := r.call() // with the phone as the primary
	// The owner goes on with another phone.
	a := r.phone.Acc
	next := testkit.NewDevice(t, r.s.URL, a, a.List.NextDeviceID+120)
	body := restoreBody(a.Next(t, func(l *account.List) { l.NextDeviceID = next.ID + 1 }, next.Entry(true)))
	body.Record, body.SignedManifest = next.Rec, next.Manifest(1)
	r.send(next, body).Want(t, 204, "")
	a.Accept(t, body.SignedList)

	r.send(r.phone, old).Want(t, 409, wire.CodeListConflict)
	old.Resets = nil
	r.send(r.phone, old).Want(t, 409, wire.CodeListConflict)
	// With the newest list it is not the primary.
	now := restoreBody(body.SignedList)
	now.Records = []wire.Bytes{next.Rec, r.phone.Rec}
	if got := r.send(r.phone, now); got.Status < 400 {
		t.Errorf("%d", got.Status)
	}
	state(t, next)
}

// The account key is the same, and only the primary device has changed since the
// backup: no statements are needed, and what the server knows may come along.
func TestRepairWithTheSameKey(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = "" })
	old := testkit.Register(t, s.URL, "alice")
	a := old.Acc
	pc := testkit.NewDevice(t, s.URL, a, 2)
	l := a.Next(t, nil, old.Entry(true), pc.Entry(false))
	old.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}).Want(t, 204, "")
	a.Accept(t, l)
	restore := s.Backup(t)
	phone := testkit.NewDevice(t, s.URL, a, 102)
	body := restoreBody(a.Next(t, func(l *account.List) { l.NextDeviceID = 103 }, pc.Entry(false), phone.Entry(true)))
	body.Record, body.SignedManifest = phone.Rec, phone.Manifest(1)
	phone.Call(http.MethodPost, "/v2/account/restore", body).Want(t, 204, "")
	want := state(t, phone)

	restore()
	restart(t, s)
	again := restoreBody(body.SignedList)
	again.Records = []wire.Bytes{pc.Rec, phone.Rec}
	again.IntroToken = &wire.IntroToken{Token: testkit.Random(32), Ver: 7}
	pc.Call(http.MethodPost, "/v2/account/restore", again).Want(t, 400, wire.CodeInvalidPayload)
	phone.Call(http.MethodPost, "/v2/account/restore", again).Want(t, 204, "")
	got := state(t, phone)
	if want.ManifestID = 0; !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
	if st := state(t, pc); st.ManifestID != 0 && st.ManifestID != 1 {
		t.Errorf("%+v", st)
	}
}

// Both the repair and everything before it can be applied from the journal.
func TestRepairIsInTheJournal(t *testing.T) {
	t.Parallel()
	r := newRepairable(t, true)
	r.back()
	restart(t, r.s)
	r.check(t) // the resets, the restore and the list

	// Now the journal is lost too, and the phone repairs the account. That goes
	// into the new journal.
	newJournal := func() {
		t.Helper()
		r.back()
		r.s.Exec(t, `DELETE FROM server_settings WHERE name = 'journal_position'`)
		restart(t, r.s)
	}
	remove(t, r.s.Journal())
	newJournal()
	r.send(r.phone, r.call()).Want(t, 204, "")
	r.check(t)
	newJournal()
	r.check(t)
	if n := lines(t, r.s.Journal()); n != 1 {
		t.Errorf("%d entries", n)
	}
}

// Whoever had the old key may have used up the numbers of the account. A reset
// is not bound by them (§3.6), and it may use an id again.
func TestResetIsNotBoundByNumbers(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	old := testkit.Register(t, s.URL, "alice")
	a := old.Acc
	l := a.Next(t, func(l *account.List) { l.Version, l.NextDeviceID = 1<<32-1, 1<<16-1 }, old.Entry(true))
	old.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l}).Want(t, 204, "")
	a.Accept(t, l)
	_, token := wakeSocket(t, old)
	testkit.To(old, 4096).Send(t, s.URL).Want(t, 202, "")

	_, key := newCode(t)
	fresh := *a
	fresh.AIK, fresh.IntroToken, fresh.Contact = key, testkit.Random(32), testkit.Random(32)
	d := testkit.NewDevice(t, s.URL, &fresh, 1)
	in := &wire.Reset{V: wire.Version, Record: d.Rec, IntroToken: fresh.IntroToken, SignedManifest: d.Manifest(1)}
	in.SignedList = fresh.Next(t, func(l *account.List) { l.Version, l.NextDeviceID = 29_980_000, 2 }, d.Entry(true))
	in.ContactToken.Hash = testkit.Hash(fresh.Contact)
	st, err := account.SignReset(a.AIK, a.ID, key.PublicKey(), in.List)
	if err != nil {
		t.Fatal(err)
	}
	in.Reset = wire.ResetStatement{Statement: st.Statement, Sig: st.Signature}
	fresh.Accept(t, in.SignedList)
	sendReset(d, in).Want(t, 200, "")
	sendReset(d, in).Want(t, 200, "")
	if got := state(t, d); got.ListVersion != 29_980_000 || got.IntroTokenVer != 101 || got.ManifestID != 1 {
		t.Errorf("%+v", got)
	}
	old.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 401, wire.CodeSignatureInvalid)
	if again, _ := testkit.DialWake(t, s.URL, token); again != nil {
		t.Error("the old wake token works for the new device")
	}
	if got := d.Fetch(); len(got.Messages) != 0 {
		t.Errorf("%d messages of the old device", len(got.Messages))
	}
	// Entries of the old key have higher numbers and are known all the same.
	want := state(t, d)
	s.Exec(t, `DELETE FROM server_settings WHERE name = 'journal_position'`)
	restart(t, s)
	if got := state(t, d); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
}
