package httpapi_test

import (
	"math"
	"net/http"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// resetTo prepares a reset whose new device has the given id, with low numbers in
// the list (§3.6).
func resetTo(t *testing.T, a *testkit.Account, url string, id uint16) (*testkit.Device, *wire.Reset) {
	t.Helper()
	_, key := newCode(t)
	fresh := *a
	fresh.AIK, fresh.IntroToken, fresh.Contact = key, testkit.Random(32), testkit.Random(32)
	d := testkit.NewDevice(t, url, &fresh, id)
	in := &wire.Reset{V: wire.Version, Record: d.Rec, IntroToken: fresh.IntroToken, SignedManifest: d.Manifest(1)}
	in.SignedList = fresh.Next(t, func(l *account.List) { l.Version, l.NextDeviceID = 29_980_000, id+1 }, d.Entry(true))
	in.ContactToken.Hash = testkit.Hash(fresh.Contact)
	st, err := account.SignReset(a.AIK, a.ID, key.PublicKey(), in.List)
	if err != nil {
		t.Fatal(err)
	}
	in.Reset = wire.ResetStatement{Statement: st.Statement, Sig: st.Signature}
	fresh.Accept(t, in.SignedList)
	return d, in
}

// Nobody can write an entry into the journal that the server cannot apply at its
// next start on an older backup.
func TestHugeTokenVersionsInTheJournal(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	mallory := testkit.Register(t, s.URL, "mallory")
	back := s.Backup(t)
	// A "repair" with a statement of her own, at a server that lacks nothing.
	d, in := resetTo(t, mallory.Acc, s.URL, 2)
	d.Call(http.MethodPost, "/v2/account/restore", &wire.Restore{
		V: wire.Version, SignedList: in.SignedList, Records: []wire.Bytes{d.Rec}, Resets: []wire.ResetStatement{in.Reset},
		IntroToken:   &wire.IntroToken{Token: in.IntroToken, Ver: math.MaxInt32},
		ContactToken: &wire.ContactToken{Hash: in.ContactToken.Hash, Ver: math.MaxInt32},
	}).Want(t, 204, "")
	d2, in2 := resetTo(t, d.Acc, s.URL, 3)
	sendReset(d2, in2).Want(t, 200, "")
	// Alice is honest and registers after the backup.
	alice := testkit.Register(t, s.URL, "alice")
	want := state(t, d2)
	back()
	restart(t, s)
	state(t, alice)
	if got := state(t, d2); got.ContactTokenVer != want.ContactTokenVer || got.IntroTokenVer != want.IntroTokenVer {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// Everything that does not fit together is refused, and nothing is stored.
func TestCombinationsOfRecords(t *testing.T) {
	t.Parallel()
	r := newRepairable(t, false)
	stranger := testkit.Register(t, r.s.URL, "stranger") // gone with the backup
	r.back()
	restart(t, r.s)
	a := r.phone.Acc
	twin := testkit.NewDevice(t, r.s.URL, a, r.pc.ID)
	_, forkKey := newCode(t)
	_, fork := prepareReset(t, r.first.Acc, r.s.URL, forkKey)
	for name, c := range map[string]struct {
		change func(*wire.Restore)
		by     *testkit.Device
		status int
		code   wire.Code
	}{
		"own record twice in records":  {func(in *wire.Restore) { in.Records = append(in.Records, r.phone.Rec) }, r.phone, 400, wire.CodeInvalidPayload},
		"PC twice":                     {func(in *wire.Restore) { in.Records = append(in.Records, r.pc.Rec) }, r.phone, 400, wire.CodeInvalidPayload},
		"PC's id with another record":  {func(in *wire.Restore) { in.Records = append(in.Records, twin.Rec) }, r.phone, 400, wire.CodeInvalidPayload},
		"twin instead of PC":           {func(in *wire.Restore) { in.Records[1] = twin.Rec }, r.phone, 400, wire.CodeInvalidPayload},
		"stranger's record":            {func(in *wire.Restore) { in.Records = append(in.Records, stranger.Rec) }, r.phone, 400, wire.CodeInvalidPayload},
		"old phone's record":           {func(in *wire.Restore) { in.Records = append(in.Records, r.first.Rec) }, r.phone, 400, wire.CodeInvalidPayload},
		"null record":                  {func(in *wire.Restore) { in.Records = append(in.Records, nil) }, r.phone, 400, wire.CodeInvalidPayload},
		"record without manifest":      {func(in *wire.Restore) { in.Record = r.phone.Rec }, r.phone, 401, wire.CodeSignatureInvalid},
		"manifest of the PC":           {func(in *wire.Restore) { in.SignedManifest = r.pc.Manifest(1) }, r.phone, 401, wire.CodeSignatureInvalid},
		"record of the PC, own in all": {func(in *wire.Restore) { in.Record = r.pc.Rec }, r.phone, 401, wire.CodeSignatureInvalid},
		"statement twice":              {func(in *wire.Restore) { in.Resets = []wire.ResetStatement{in.Resets[0], in.Resets[0], in.Resets[1]} }, r.phone, 400, wire.CodeInvalidPayload},
		"fork at the start":            {func(in *wire.Restore) { in.Resets = []wire.ResetStatement{fork.Reset, in.Resets[1]} }, r.phone, 400, wire.CodeInvalidPayload},
		"fork only":                    {func(in *wire.Restore) { in.Resets = []wire.ResetStatement{fork.Reset} }, r.phone, 401, wire.CodeSignatureInvalid},
		"old phone signs":              {func(in *wire.Restore) {}, r.first, 400, wire.CodeInvalidPayload},
	} {
		in := r.call()
		c.change(in)
		if got := r.send(c.by, in); got.Status != c.status || got.Code() != c.code {
			t.Errorf("%s: %d %s, want %d %s; %s", name, got.Status, got.Code(), c.status, c.code, got.Body)
		}
	}
	if n := r.s.Count(t, `SELECT count(*) FROM identity_resets`); n != 0 {
		t.Fatalf("%d resets were stored", n)
	}
	// Record and the same one in records, with a manifest: fine, and the bundle is there.
	in := r.call()
	in.Record, in.SignedManifest = r.phone.Rec, r.phone.Manifest(1)
	r.send(r.phone, in).Want(t, 204, "")
	testkit.Get(t, r.s.URL+"/v2/identity/"+a.ID.String()+"/devices/"+itoa(r.phone.ID)+"/bundle").Want(t, 200, "")
	testkit.Get(t, r.s.URL+"/v2/identity/"+a.ID.String()+"/devices/"+itoa(r.pc.ID)+"/bundle").Want(t, 409, "device_not_ready")
	// Overlap: the server has all, and the phone sends a changed list with resets.
	l := a.Next(t, nil, r.phone.Entry(true))
	in = r.call()
	in.SignedList, in.Records = l, []wire.Bytes{r.phone.Rec}
	r.send(r.phone, in).Want(t, 409, wire.CodeListConflict)
	// Other tokens in a repeat are not stored.
	in = r.call()
	in.ContactToken.Ver += 5
	r.send(r.phone, in).Want(t, 204, "")
	r.check(t)
}

// A repair against everything else at once. Whatever wins, the account is whole,
// and the journal leads to the same one.
func TestRepairCrossing(t *testing.T) {
	t.Parallel()
	for i := range 6 {
		r := newRepairable(t, i%2 == 0)
		r.back()
		if r.s.Journal() != "" {
			remove(t, r.s.Journal())
			r.s.Exec(t, `DELETE FROM server_settings WHERE name = 'journal_position'`)
		}
		restart(t, r.s)
		thief, in := resetTo(t, r.first.Acc, r.s.URL, 7)
		pc := testkit.NewDevice(t, r.s.URL, r.first.Acc, 2)
		l := r.first.Acc.Next(t, nil, r.first.Entry(true), pc.Entry(false))
		var wg sync.WaitGroup
		for range 3 {
			wg.Go(func() {
				g := r.send(r.phone, r.call())
				if g.Status != 204 && g.Code() != wire.CodeListConflict && g.Code() != wire.CodeUserNotFound {
					t.Errorf("repair: %d %s", g.Status, g.Code())
				}
			})
		}
		wg.Go(func() {
			if g := sendReset(thief, in); g.Status != 200 && g.Code() != wire.CodeListConflict && g.Code() != wire.CodeUserNotFound {
				t.Errorf("reset: %d %s", g.Status, g.Code())
			}
		})
		wg.Go(func() {
			g := r.first.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}})
			if g.Status >= 500 {
				t.Errorf("list: %d %s", g.Status, g.Code())
			}
		})
		wg.Go(func() {
			if g := r.first.Call(http.MethodPut, "/v2/account/contact-token", &wire.PutContactToken{V: wire.Version, Hash: testkit.Random(32), Ver: 2}); g.Status >= 500 {
				t.Errorf("token: %d %s", g.Status, g.Code())
			}
		})
		if i >= 4 {
			wg.Go(func() {
				if g := r.first.DeleteAccount(); g.Status >= 500 {
					t.Errorf("delete: %d %s", g.Status, g.Code())
				}
			})
		}
		wg.Wait()
		g := testkit.Get(t, r.s.URL+"/v2/users/alice")
		if g.Status == 200 {
			verifyIdentity(t, r.phone.Acc, g, r.first.Acc.AIK.PublicKey())
			if r.s.Journal() != "" {
				r.back()
				r.s.Exec(t, `DELETE FROM server_settings WHERE name = 'journal_position'`)
				restart(t, r.s)
				if h := testkit.Get(t, r.s.URL+"/v2/users/alice"); string(h.Body) != string(g.Body) {
					t.Errorf("after the journal:\n%.200s\n%.200s", h.Body, g.Body)
				}
			}
		}
	}
}

// 256 resets, through the repair call.
func TestMaxResets(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = "" })
	first := testkit.Register(t, s.URL, "alice")
	cur := first
	chainOf := func(n int) (*testkit.Device, []wire.ResetStatement) {
		d, out := cur, []wire.ResetStatement{}
		for range n {
			next, in := resetTo(t, d.Acc, s.URL, 1)
			out, d = append(out, in.Reset), next
		}
		return d, out
	}
	send := func(d *testkit.Device, resets []wire.ResetStatement) *testkit.Response {
		return d.Call(http.MethodPost, "/v2/account/restore", &wire.Restore{
			V: wire.Version, SignedList: wire.SignedList{List: d.Acc.RawList, Sig: d.Acc.ListSig}, Records: []wire.Bytes{d.Rec}, Resets: resets,
			IntroToken:   &wire.IntroToken{Token: d.Acc.IntroToken, Ver: 5},
			ContactToken: &wire.ContactToken{Hash: testkit.Hash(d.Acc.Contact), Ver: 5},
		})
	}
	for i := range 12 {
		if i == 9 {
			restart(t, s) // for a new allowance
		}
		d, rs := chainOf(20)
		send(d, rs).Want(t, 204, "")
		cur = d
	}
	d, rs := chainOf(17)
	send(d, rs).Want(t, 403, wire.CodeForbidden)
	d, rs = chainOf(16)
	send(d, rs).Want(t, 204, "")
	g := testkit.Get(t, s.URL+"/v2/users/alice").Want(t, 200, "")
	verifyIdentity(t, d.Acc, g, first.Acc.AIK.PublicKey())
	next, in := resetTo(t, d.Acc, s.URL, 1)
	sendReset(next, in).Want(t, 403, wire.CodeForbidden)
}

// What was used up under the old key does not count for the next one, not even
// for a device with the same id.
func TestQuotaEndsWithTheKey(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = "" })
	old := testkit.Register(t, s.URL, "alice")
	a := old.Acc
	for range 100 {
		l := a.Next(t, nil, old.Entry(true))
		old.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l}).Want(t, 204, "")
		a.Accept(t, l)
	}
	d, in := resetTo(t, a, s.URL, 1)
	sendReset(d, in).Want(t, 200, "")
	pc := testkit.NewDevice(t, s.URL, d.Acc, 2)
	l := d.Acc.Next(t, nil, d.Entry(true), pc.Entry(false))
	if r := d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}); r.Status != 204 {
		t.Errorf("the new phone cannot link a PC: %d %s", r.Status, r.Code())
	}
}

// A repair entry that is applied to a database that has a part of it already.
func TestRepairEntryOnANewerBackup(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name   string
		resets int // that the newer backup has
	}{{"after one of two resets", 1}, {"after both, with an older list", 2}} {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = "" })
			first := testkit.Register(t, s.URL, "alice")
			older := s.Backup(t)
			var newer func()
			var resets []wire.ResetStatement
			d := first
			var stolen *testkit.Device
			for i := range 2 {
				_, key := newCode(t)
				next, in := prepareReset(t, d.Acc, s.URL, key)
				sendReset(next, in).Want(t, 200, "")
				resets, d = append(resets, in.Reset), next
				if i+1 == c.resets {
					stolen = testkit.NewDevice(t, s.URL, d.Acc, d.Acc.List.NextDeviceID)
					l := d.Acc.Next(t, nil, d.Entry(true), stolen.Entry(false))
					d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{stolen.Rec}}).Want(t, 204, "")
					d.Acc.Accept(t, l)
					newer = s.Backup(t)
					l = d.Acc.Next(t, nil, d.Entry(true)) // the PC was stolen
					d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l}).Want(t, 204, "")
					d.Acc.Accept(t, l)
				}
			}
			want := state(t, d)
			// The operator restores the wrong backup, now with a journal, and the
			// phone repairs the account.
			older()
			s.SetJournal(filepath.Join(t.TempDir(), "journal"))
			restart(t, s)
			d.Call(http.MethodPost, "/v2/account/restore", &wire.Restore{
				V: wire.Version, SignedList: wire.SignedList{List: d.Acc.RawList, Sig: d.Acc.ListSig}, Records: []wire.Bytes{d.Rec}, Resets: resets,
				IntroToken:   &wire.IntroToken{Token: d.Acc.IntroToken, Ver: want.IntroTokenVer},
				ContactToken: &wire.ContactToken{Hash: testkit.Hash(d.Acc.Contact), Ver: want.ContactTokenVer},
			}).Want(t, 204, "")
			state(t, d)
			stolen.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
			// Then the right one, as docs/OPERATING.md says.
			newer()
			s.Exec(t, `DELETE FROM server_settings WHERE name = 'journal_position'`)
			restart(t, s)
			if r := stolen.Call(http.MethodGet, "/v2/account/state", nil); r.Status == 200 {
				t.Errorf("the stolen PC is back although the journal has its removal")
			}
			if r := d.Call(http.MethodGet, "/v2/account/state", nil); r.Status != 200 {
				t.Errorf("the phone: %d %s", r.Status, r.Code())
			} else if got := state(t, d); got.ListVersion != want.ListVersion ||
				got.IntroTokenVer != want.IntroTokenVer || got.ContactTokenVer != want.ContactTokenVer {
				t.Errorf("%+v, want %+v", got, want)
			}
		})
	}
}

// The operator lowered the limit, and the server went back to a time when the
// account had one device. It gets back what it had.
func TestRepairAboveTheDeviceLimit(t *testing.T) {
	t.Parallel()
	var cfg *settings.Settings
	s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = ""; cfg = c })
	first := testkit.Register(t, s.URL, "alice")
	back := s.Backup(t)
	_, key := newCode(t)
	d, in := prepareReset(t, first.Acc, s.URL, key)
	sendReset(d, in).Want(t, 200, "")
	pc := testkit.NewDevice(t, s.URL, d.Acc, d.Acc.List.NextDeviceID)
	l := d.Acc.Next(t, nil, d.Entry(true), pc.Entry(false))
	d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}).Want(t, 204, "")
	d.Acc.Accept(t, l)
	cfg.MaxDevices = 1
	back()
	restart(t, s)
	if r := d.Call(http.MethodPost, "/v2/account/restore", &wire.Restore{
		V: wire.Version, SignedList: l, Records: []wire.Bytes{d.Rec, pc.Rec}, Resets: []wire.ResetStatement{in.Reset},
		IntroToken:   &wire.IntroToken{Token: d.Acc.IntroToken, Ver: 101},
		ContactToken: &wire.ContactToken{Hash: testkit.Hash(d.Acc.Contact), Ver: 101},
	}); r.Status != 204 {
		t.Errorf("%d %s", r.Status, r.Code())
	}
}

// Whoever had the key may have used up the versions of the tokens. A reset makes
// them begin anew.
func TestTokenVersionsBeginAnew(t *testing.T) {
	t.Parallel()
	r := newRepairable(t, false)
	r.back()
	restart(t, r.s)
	in := r.call()
	in.ContactToken.Ver, in.IntroToken.Ver = math.MaxUint32, math.MaxUint32
	r.send(r.phone, in).Want(t, 204, "")
	d, reset := resetTo(t, r.phone.Acc, r.s.URL, 900)
	var done wire.ResetDone
	sendReset(d, reset).Want(t, 200, "").JSON(t, &done)
	if done.ContactTokenVer != 1 || done.IntroTokenVer != 1 {
		t.Errorf("versions after the reset: %+v", done)
	}
	d.Call(http.MethodPut, "/v2/account/contact-token", &wire.PutContactToken{V: wire.Version, Hash: testkit.Random(32), Ver: 2}).Want(t, 204, "")
}

// A request that the old phone began before a reset does nothing to the new one,
// which may have the same id.
func TestOldDeviceCannotActAsTheNewOne(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	old := testkit.Register(t, s.URL, "alice")
	evil := testkit.Random(32)
	began := map[string]func() *testkit.Response{}
	for path, v := range map[string]any{
		"/v2/account/contact-token": &wire.PutContactToken{V: wire.Version, Hash: testkit.Hash(evil), Ver: 500},
		"/v2/account/intro-token":   &wire.PutIntroToken{V: wire.Version, Token: evil, Ver: 500},
		"/v2/devices/self/wake":     &wire.PutWake{V: wire.Version, Hash: testkit.Hash(evil)},
		"/v2/devices/self/prekeys":  &wire.PutPrekeys{V: wire.Version, SignedManifest: old.Manifest(1)},
	} {
		body := testkit.JSON(t, v)
		began[path] = stall(t, s.URL, http.MethodPut, path, old.Sign(http.MethodPut, path, body), body)
	}
	d, in := resetTo(t, old.Acc, s.URL, 1)
	sendReset(d, in).Want(t, 200, "")
	before := state(t, d)
	for path, finish := range began {
		if r := finish(); r.Status != 401 {
			t.Errorf("%s: %d %s", path, r.Status, r.Code())
		}
	}
	if after := state(t, d); !reflect.DeepEqual(after, before) {
		t.Errorf("%+v, want %+v", after, before)
	}
}

// A reset waits for requests of the account's devices, but not for one whose
// body does not come.
func TestResetDoesNotWaitForABody(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	old := testkit.Register(t, s.URL, "alice")
	body := testkit.JSON(t, &wire.PutIntroToken{V: wire.Version, Token: testkit.Random(32), Ver: 2})
	finish := stall(t, s.URL, http.MethodPut, "/v2/account/intro-token", old.Sign(http.MethodPut, "/v2/account/intro-token", body), body)
	d, in := resetTo(t, old.Acc, s.URL, 1)
	start := time.Now()
	sendReset(d, in).Want(t, 200, "")
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("the reset took %v", took)
	}
	finish().Want(t, 401, wire.CodeSignatureInvalid)
}

func TestResetsAreLimited(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = "" })
	d := testkit.Register(t, s.URL, "alice")
	for range 10 {
		next, in := resetTo(t, d.Acc, s.URL, 1)
		sendReset(next, in).Want(t, 200, "")
		sendReset(next, in).Want(t, 200, "")
		d = next
	}
	next, in := resetTo(t, d.Acc, s.URL, 1)
	sendReset(next, in).Want(t, 429, wire.CodeRateLimited)
}

// Key and list are public. The repeat of a request is answered only to the
// device that could make it.
func TestRepeatNeedsTheDevice(t *testing.T) {
	t.Parallel()
	r := newRepairable(t, false)
	a := *r.phone.Acc
	fake := testkit.NewDevice(t, r.s.URL, &a, r.phone.ID)
	in := r.call()
	in.Records[0] = fake.Rec
	if got := r.send(fake, in); got.Status < 400 {
		t.Errorf("restore: %d", got.Status)
	}
	old := testkit.Register(t, r.s.URL, "bob")
	d, reset := resetTo(t, old.Acc, r.s.URL, 5)
	sendReset(d, reset).Want(t, 200, "")
	fake = testkit.NewDevice(t, r.s.URL, d.Acc, 5)
	reset.Record = fake.Rec
	if got := sendReset(fake, reset); got.Status < 400 {
		t.Errorf("reset: %d", got.Status)
	}
}

// The same when the request arrives while the reset is being stored. The row lock
// stands for any delay between the check of the device and the write.
func TestOldDeviceDuringTheReset(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	old := testkit.Register(t, s.URL, "alice")
	d, in := resetTo(t, old.Acc, s.URL, 1)
	tx, err := s.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	// Both wait for the row of the account; the reset came first.
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM accounts WHERE username = 'alice' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	r1 := make(chan *testkit.Response, 1)
	r2 := make(chan *testkit.Response, 1)
	go func() { r1 <- sendReset(d, in) }()
	time.Sleep(200 * time.Millisecond)
	evil := testkit.Random(32)
	go func() {
		r2 <- old.Call(http.MethodPut, "/v2/account/intro-token", &wire.PutIntroToken{V: wire.Version, Token: evil, Ver: 150})
	}()
	time.Sleep(200 * time.Millisecond)
	_ = tx.Rollback(t.Context())
	(<-r1).Want(t, 200, "")
	if r := <-r2; r.Status != 401 {
		t.Errorf("the old device: %d %s", r.Status, r.Code())
	}
}

// While the journal is slow, only those wait who changed something.
func TestSlowJournalHoldsUpNobodyElse(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	alice := testkit.Register(t, s.URL, "alice")
	d, in := resetTo(t, alice.Acc, s.URL, 1)
	tx, err := s.Pool.Begin(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(t.Context(), `SELECT 1 FROM server_settings WHERE name = 'journal_position' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	wg.Go(func() {
		alice.Call(http.MethodPut, "/v2/account/intro-token", &wire.PutIntroToken{V: wire.Version, Token: testkit.Random(32), Ver: 2}).Want(t, 204, "")
	})
	time.Sleep(200 * time.Millisecond)
	wg.Go(func() { sendReset(d, in).Want(t, 200, "") })
	time.Sleep(200 * time.Millisecond)
	// The new device is there, so the reset did not wait for the first change.
	start := time.Now()
	d.Call(http.MethodGet, "/v2/messages", nil).Want(t, 200, "")
	if took := time.Since(start); took > 2*time.Second {
		t.Errorf("fetching took %v", took)
	}
	_ = tx.Rollback(t.Context())
	wg.Wait()
}

// Whatever a device asked before, a reset does not wait for it for ever.
func TestEveryRequestEnds(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	old := testkit.Register(t, s.URL, "alice")
	old.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 200, "")
	old.Call(http.MethodGet, "/v2/account/state?start=x", nil).Want(t, 400, wire.CodeInvalidPayload)
	old.Call(http.MethodGet, "/v2/messages", nil).Want(t, 200, "")
	old.Call(http.MethodGet, "/v2/messages?limit=x", nil).Want(t, 400, wire.CodeInvalidPayload)
	old.Call(http.MethodPut, "/v2/devices/self/push", &wire.PutPush{V: wire.Version}).Want(t, 200, "")
	old.Call(http.MethodPost, "/v2/messages/ack", &wire.AckMessages{V: wire.Version}).Want(t, 204, "")
	old.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: wire.SignedList{List: old.Acc.RawList, Sig: old.Acc.ListSig}}).Want(t, 204, "")
	live := old.Connect()
	sock, _ := wakeSocket(t, old)
	d, in := resetTo(t, old.Acc, s.URL, 1)
	done := make(chan *testkit.Response, 1)
	go func() { done <- sendReset(d, in) }()
	select {
	case r := <-done:
		r.Want(t, 200, "")
	case <-time.After(10 * time.Second):
		t.Fatal("the reset waits")
	}
	live.WaitClosed()
	sock.WaitClosed()
	d.Connect()
	testkit.To(d, 4096).Send(t, s.URL).Want(t, 202, "")
}

// A list from a clock that is ahead would stay the newest for too long.
func TestListFromTheFuture(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	a := d.Acc
	ahead := func(by time.Duration) func(*account.List) {
		return func(l *account.List) { l.IssuedAt = uint64(time.Now().Add(by).UnixMilli()) }
	}
	put := func(by time.Duration) *testkit.Response {
		l := a.Next(t, ahead(by), d.Entry(true))
		return d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l})
	}
	put(6*time.Minute).Want(t, 401, wire.CodeTimestampOutOfWindow)

	phone := testkit.NewDevice(t, s.URL, a, 150)
	body := restoreBody(a.Next(t, ahead(6*time.Minute), phone.Entry(true)))
	body.Record, body.SignedManifest = phone.Rec, phone.Manifest(1)
	phone.Call(http.MethodPost, "/v2/account/restore", body).Want(t, 401, wire.CodeTimestampOutOfWindow)

	_, in := resetTo(t, a, s.URL, 9)
	_, key := newCode(t)
	fresh := *a
	fresh.AIK = key
	n := testkit.NewDevice(t, s.URL, &fresh, 9)
	in.Record, in.SignedManifest = n.Rec, n.Manifest(1)
	in.SignedList = fresh.Next(t, ahead(6*time.Minute), n.Entry(true))
	st, err := account.SignReset(a.AIK, a.ID, key.PublicKey(), in.List)
	if err != nil {
		t.Fatal(err)
	}
	in.Reset = wire.ResetStatement{Statement: st.Statement, Sig: st.Signature}
	sendReset(n, in).Want(t, 401, wire.CodeTimestampOutOfWindow)

	other, reg := testkit.NewAccount(t, s.URL, "bob")
	reg.SignedList = (&testkit.Account{ID: other.Acc.ID, AIK: other.Acc.AIK, List: &account.List{
		UserID: other.Acc.ID, NextDeviceID: 1, Username: "bob", Host: other.Acc.Host,
	}}).Next(t, ahead(6*time.Minute), other.Entry(true))
	testkit.SolvePow(t, s.URL, reg)
	other.Call(http.MethodPost, "/v2/accounts", reg).Want(t, 401, wire.CodeTimestampOutOfWindow)

	put(4*time.Minute).Want(t, 204, "")
}

// The operator loads Monday's backup, the user restores on a new phone, and then
// the operator loads Tuesday's, which has another restore with higher ids.
func TestRepairAfterTwoBackups(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = "" })
	first := testkit.Register(t, s.URL, "alice")
	a := *first.Acc // the code and the list of Monday
	monday := s.Backup(t)
	restoreOn := func(version uint32, next uint16) (*testkit.Device, *wire.Restore) {
		acc := a
		d := testkit.NewDevice(t, s.URL, &acc, next-1)
		body := restoreBody(acc.Next(t, func(l *account.List) { l.Version, l.NextDeviceID = version, next }, d.Entry(true)))
		body.Record, body.SignedManifest = d.Rec, d.Manifest(1)
		d.Call(http.MethodPost, "/v2/account/restore", body).Want(t, 204, "")
		acc.Accept(t, body.SignedList)
		return d, body
	}
	second, _ := restoreOn(29_980_000, 200)
	tuesday := s.Backup(t)
	monday()
	restart(t, s)
	third, body := restoreOn(29_980_100, 120)
	tuesday()
	restart(t, s)
	state(t, second)
	again := restoreBody(body.SignedList)
	again.Records = []wire.Bytes{third.Rec}
	third.Call(http.MethodPost, "/v2/account/restore", again).Want(t, 204, "")
	state(t, third)
	second.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 404, wire.CodeDeviceUnknown)
}
