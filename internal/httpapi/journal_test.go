package httpapi_test

import (
	"bytes"
	"errors"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/journal"
	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

func state(t *testing.T, d *testkit.Device) *wire.AccountState {
	t.Helper()
	var st wire.AccountState
	d.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 200, "").JSON(t, &st)
	return &st
}

func restart(t *testing.T, s *testkit.Server) {
	t.Helper()
	if err := s.Restart(t); err != nil {
		t.Fatal(err)
	}
}

// The point of the journal: an older database comes back, and nothing that
// somebody did to protect an account is undone (§14.2).
func TestJournalAfterARestoredBackup(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	alice, bob, carol := testkit.Register(t, s.URL, "alice"), testkit.Register(t, s.URL, "bob"), testkit.Register(t, s.URL, "carol")
	link := func(d *testkit.Device, id uint16) *testkit.Device {
		t.Helper()
		pc := testkit.NewDevice(t, s.URL, d.Acc, id)
		l := d.Acc.Next(t, nil, d.Entry(true), pc.Entry(false))
		d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}).Want(t, 204, "")
		d.Acc.Accept(t, l)
		return pc
	}
	stolen := link(alice, 2)
	restore := s.Backup(t)

	// Alice removes the stolen PC, links another one and replaces her tokens.
	l := alice.Acc.Next(t, nil, alice.Entry(true))
	alice.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l}).Want(t, 204, "")
	alice.Acc.Accept(t, l)
	pc := link(alice, 3)
	oldIntro, oldContact := alice.Acc.IntroToken, alice.Acc.Contact
	alice.Acc.IntroToken = testkit.Random(32)
	alice.Call(http.MethodPut, "/v2/account/intro-token", &wire.PutIntroToken{V: wire.Version, Token: alice.Acc.IntroToken, Ver: 2}).Want(t, 204, "")
	for ver := uint32(2); ver <= 3; ver++ {
		alice.Acc.Contact = testkit.Random(32)
		alice.Call(http.MethodPut, "/v2/account/contact-token", &wire.PutContactToken{
			V: wire.Version, Hash: testkit.Hash(alice.Acc.Contact), Ver: ver, StopPrevious: ver == 2,
		}).Want(t, 204, "")
	}
	// Bob lost his phone and resets the key. Carol deletes her account.
	code, key := newCode(t)
	_ = code
	bobNew, in := prepareReset(t, bob.Acc, s.URL, key)
	sendReset(bobNew, in).Want(t, 200, "")
	carol.DeleteAccount().Want(t, 204, "")
	// Dave is new, and restores with the recovery code right away.
	dave := testkit.Register(t, s.URL, "dave")
	daveNew := testkit.NewDevice(t, s.URL, dave.Acc, 2)
	body := restoreBody(dave.Acc.Next(t, nil, daveNew.Entry(true)))
	body.Record, body.SignedManifest = daveNew.Rec, daveNew.Manifest(1)
	daveNew.Call(http.MethodPost, "/v2/account/restore", body).Want(t, 204, "")
	before := map[*testkit.Device]*wire.AccountState{alice: state(t, alice), bobNew: state(t, bobNew), daveNew: state(t, daveNew)}

	restore()
	restart(t, s)
	check := func() {
		t.Helper()
		for d, want := range before {
			got := state(t, d)
			if got.ListVersion != want.ListVersion || !bytes.Equal(got.ListHash, want.ListHash) || !bytes.Equal(got.AccountFP, want.AccountFP) ||
				got.IntroTokenVer != want.IntroTokenVer || !bytes.Equal(got.IntroTokenHash, want.IntroTokenHash) ||
				got.ContactTokenVer != want.ContactTokenVer || !bytes.Equal(got.ContactTokenHash, want.ContactTokenHash) {
				t.Errorf("%s: %+v, want %+v", want.Username, got, want)
			}
		}
	}
	check()
	for name, d := range map[string]*testkit.Device{"stolen": stolen, "bob's lost phone": bob, "dave's replaced phone": dave} {
		if r := d.Call(http.MethodGet, "/v2/account/state", nil); r.Code() != wire.CodeDeviceRevoked {
			t.Errorf("%s: %d %s", name, r.Status, r.Code())
		}
	}
	if r := carol.Call(http.MethodGet, "/v2/account/state", nil); r.Status == 200 {
		t.Error("the deleted account is back")
	}
	testkit.Get(t, s.URL+"/v2/users/carol").Want(t, 404, wire.CodeUserNotFound)
	_, taken := testkit.NewAccount(t, s.URL, "carol")
	testkit.SolvePow(t, s.URL, taken)
	if n := s.Count(t, `SELECT count(*) FROM username_reservations WHERE username = 'carol' AND until > now() + interval '29 days'`); n != 1 {
		t.Error("the name of the deleted account is free")
	}
	// Devices that came out of the journal have no prekeys until they upload
	// some, and the state tells them.
	if st := state(t, pc); st.ManifestID != 0 {
		t.Errorf("the new PC: %+v", st)
	}
	if st := state(t, alice); st.ManifestID != 1 {
		t.Errorf("the phone: %+v", st)
	}
	// The overlap of the contact token is as it was: version 1 was stopped,
	// version 2 is replaced and still valid.
	if n := s.Count(t, `SELECT count(*) FROM old_contact_tokens WHERE ver = 2 AND valid_until > now() + interval '6 days'`); n != 1 {
		t.Error("the overlap is gone")
	}
	testkit.To(alice, 4096).Send(t, s.URL).Want(t, 202, "")
	for name, tok := range map[string][]byte{"intro": oldIntro, "contact": oldContact} {
		m := testkit.To(alice, 4096)
		m.Token = tok
		m.Send(t, s.URL).Want(t, 403, wire.CodeDeliveryRejected)
		_ = name
	}
	if n := s.Count(t, `SELECT count(*) FROM journal_outbox`); n != 0 {
		t.Errorf("%d entries wait", n)
	}

	// The server goes on, and another start changes nothing.
	l = alice.Acc.Next(t, nil, alice.Entry(true))
	alice.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l}).Want(t, 204, "")
	delete(before, alice)
	restart(t, s)
	check()

	// Even a second time, and with the position forgotten.
	restore()
	s.Exec(t, `DELETE FROM server_settings WHERE name = 'journal_position'`)
	restart(t, s)
	check()
	if st := state(t, alice); st.ListVersion != 5 {
		t.Errorf("version %d", st.ListVersion)
	}
}

// A backup that is older than the journal reaches. The operator lets the server
// go on with what is there: later entries do not depend on those that are gone.
func TestJournalThatWasPruned(t *testing.T) {
	t.Parallel()
	var cfg *settings.Settings
	s := testkit.Start(t, func(c *settings.Settings) { cfg = c })
	d := testkit.Register(t, s.URL, "alice")
	restore := s.Backup(t)
	pc := testkit.NewDevice(t, s.URL, d.Acc, 2)
	l := d.Acc.Next(t, nil, d.Entry(true), pc.Entry(false))
	d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}).Want(t, 204, "")
	d.Acc.Accept(t, l)
	keep := cfg.JournalKeep
	cfg.JournalKeep = -49 * time.Hour // as if two days had gone by
	restart(t, s)
	if err := s.Home.Tidy(t.Context()); err != nil {
		t.Fatal(err)
	}
	if n := lines(t, s.Journal()); n != 0 {
		t.Fatalf("%d entries left", n)
	}
	cfg.JournalKeep = keep
	restart(t, s)
	l = d.Acc.Next(t, nil, d.Entry(true), pc.Entry(false))
	d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l}).Want(t, 204, "")
	restore()
	if err := s.Restart(t); !errors.Is(err, journal.ErrLost) || !strings.Contains(err.Error(), "does not reach back") {
		t.Fatal(err)
	}
	if err := s.Store.ForgetJournal(t.Context()); err != nil {
		t.Fatal(err)
	}
	restart(t, s)
	if st := state(t, pc); st.ListVersion != 3 {
		t.Errorf("%+v", st)
	}
}

// Running without a journal for a while leaves a gap. The server says so and
// goes on.
func TestJournalOffAndOn(t *testing.T) { //nolint:paralleltest // replaces the logger
	var cfg *settings.Settings
	s := testkit.Start(t, func(c *settings.Settings) { cfg = c; c.UsernameHold = 0 })
	d := testkit.Register(t, s.URL, "alice")
	d.DeleteAccount().Want(t, 204, "")
	path := cfg.JournalFile
	cfg.JournalFile = ""
	restart(t, s)
	again := testkit.Register(t, s.URL, "alice") // the name was free
	cfg.JournalFile = path
	var out syncBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&out, nil)))
	defer slog.SetDefault(old)
	restart(t, s)
	if log := out.String(); !strings.Contains(log, "make a new backup") || !strings.Contains(log, "known=2 refused=0") {
		t.Error(log)
	}
	state(t, again)
	again.DeleteAccount().Want(t, 204, "")
	out.Reset()
	restart(t, s)
	if log := out.String(); strings.Contains(log, "backup") {
		t.Error(log)
	}
}

func lines(t *testing.T, path string) int {
	t.Helper()
	b, err := os.ReadFile(path) //nolint:gosec // a temporary file
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Count(b, []byte("\n")) - 1
}

// journalFails makes every write to the journal fail until the function that it
// returns is called.
func journalFails(t *testing.T, s *testkit.Server) (repair func()) {
	t.Helper()
	s.Exec(t, `CREATE OR REPLACE FUNCTION fail() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'no'; END $$`)
	s.Exec(t, `CREATE TRIGGER fail BEFORE DELETE ON journal_outbox FOR EACH STATEMENT EXECUTE FUNCTION fail()`)
	return func() { t.Helper(); s.Exec(t, `DROP TRIGGER fail ON journal_outbox`) }
}

// A change is answered only after its entry is in the file. If that fails, the
// client repeats it, and nothing tells it in the meantime that it went through.
func TestChangeThatIsNotInTheJournal(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	identity := func(d *testkit.Device) *testkit.Response {
		return testkit.Get(t, s.URL+"/v2/identity/"+d.Acc.ID.String())
	}
	if n := lines(t, s.Journal()); n != 1 {
		t.Fatalf("%d entries for a registration", n)
	}
	phone := testkit.NewDevice(t, s.URL, d.Acc, 2)
	list := d.Acc.Next(t, nil, d.Entry(true))
	d.Acc.Accept(t, list)
	restore := restoreBody(d.Acc.Next(t, nil, phone.Entry(true)))
	restore.Record, restore.SignedManifest = phone.Rec, phone.Manifest(1)
	d.Acc.Accept(t, restore.SignedList)
	_, key := newCode(t)
	fresh, reset := prepareReset(t, d.Acc, s.URL, key)
	for _, c := range []struct {
		name string
		d    *testkit.Device
		call func() *testkit.Response
		want int
	}{
		{"list", d, func() *testkit.Response {
			return d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: list})
		}, 204},
		{"restore", phone, func() *testkit.Response { return phone.Call(http.MethodPost, "/v2/account/restore", restore) }, 204},
		{"reset", fresh, func() *testkit.Response { return sendReset(fresh, reset) }, 200},
		{"intro token", fresh, func() *testkit.Response {
			return fresh.Call(http.MethodPut, "/v2/account/intro-token", &wire.PutIntroToken{V: wire.Version, Token: d.Acc.IntroToken, Ver: 102})
		}, 204},
		{"contact token", fresh, func() *testkit.Response {
			return fresh.Call(http.MethodPut, "/v2/account/contact-token", &wire.PutContactToken{V: wire.Version, Hash: testkit.Hash(d.Acc.Contact), Ver: 102})
		}, 204},
	} {
		repair := journalFails(t, s)
		for _, r := range []*testkit.Response{c.call(), c.call(), c.d.Call(http.MethodGet, "/v2/account/state", nil), identity(c.d)} {
			if r.Status != 500 {
				t.Errorf("%s: got %d %s", c.name, r.Status, r.Code())
			}
		}
		repair()
		n := lines(t, s.Journal())
		c.call().Want(t, c.want, "")
		if waits := s.Count(t, `SELECT count(*) FROM journal_outbox`); waits != 0 || lines(t, s.Journal()) <= n {
			t.Errorf("%s: %d entries wait after the repeat", c.name, waits)
		}
		n = lines(t, s.Journal())
		c.call().Want(t, c.want, "")
		if got := lines(t, s.Journal()); got != n {
			t.Errorf("%s: a repeat made %d entries", c.name, got-n)
		}
		state(t, c.d)
	}

	// A registration and a deletion cannot be repeated. Asking again tells.
	bob, in := testkit.NewAccount(t, s.URL, "bob")
	testkit.SolvePow(t, s.URL, in)
	repair := journalFails(t, s)
	bob.Call(http.MethodPost, "/v2/accounts", in).Want(t, 500, wire.CodeInternalError)
	identity(bob).Want(t, 500, wire.CodeInternalError)
	testkit.Get(t, s.URL+"/v2/users/alice").Want(t, 200, "")
	identity(fresh).Want(t, 200, "") // others are not affected
	repair()
	identity(bob).Want(t, 200, "")
	if n := s.Count(t, `SELECT count(*) FROM journal_outbox`); n != 0 {
		t.Errorf("registration: %d entries wait after the lookup", n)
	}
	repair = journalFails(t, s)
	bob.DeleteAccount().Want(t, 500, wire.CodeInternalError)
	bob.DeleteAccount().Want(t, 500, wire.CodeInternalError)
	repair()
	bob.DeleteAccount().Want(t, 403, wire.CodeDeviceRevoked)
	if n := s.Count(t, `SELECT count(*) FROM journal_outbox`); n != 0 {
		t.Errorf("deletion: %d entries wait after the answer", n)
	}

	// Entries that are in the file twice do no harm.
	want := state(t, fresh)
	s.Exec(t, `DELETE FROM server_settings WHERE name = 'journal_position'`)
	restart(t, s)
	if got := state(t, fresh); !reflect.DeepEqual(got, want) {
		t.Errorf("%+v, want %+v", got, want)
	}
}

// The journal is as large as what accounts write into it.
func TestChangesAreLimited(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = "" })
	d := testkit.Register(t, s.URL, "alice")
	pc := testkit.NewDevice(t, s.URL, d.Acc, 2)
	put := func(l wire.SignedList, records ...wire.Bytes) *testkit.Response {
		return d.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: records})
	}
	l := d.Acc.Next(t, nil, d.Entry(true), pc.Entry(false))
	put(l, pc.Rec).Want(t, 204, "")
	d.Acc.Accept(t, l)
	ver := uint32(1)
	token := func(d *testkit.Device) *testkit.Response {
		return d.Call(http.MethodPut, "/v2/account/intro-token", &wire.PutIntroToken{V: wire.Version, Token: testkit.Random(32), Ver: ver + 1})
	}
	for range 100 {
		token(pc).Want(t, 204, "")
		ver++
	}
	token(pc).Want(t, 429, wire.CodeRateLimited)
	if st := state(t, d); st.IntroTokenVer != ver {
		t.Errorf("version %d: the refused change was made", st.IntroTokenVer)
	}
	// The PC cannot keep the phone from removing it.
	token(d).Want(t, 204, "")
	put(d.Acc.Next(t, nil, d.Entry(true))).Want(t, 204, "")
}

// The server stopped after the commit and before it wrote to the file.
func TestEntriesThatWaitAtTheStart(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	s.Exec(t, `INSERT INTO journal_outbox (user_id, entry) VALUES ($1, '{"type":"intro","at":1}')`, d.Acc.ID.String())
	n := lines(t, s.Journal())
	restart(t, s)
	if got := lines(t, s.Journal()); got != n+1 {
		t.Errorf("%d new entries", got-n)
	}
	if s.Count(t, `SELECT count(*) FROM journal_outbox`) != 0 {
		t.Error("it still waits")
	}
	state(t, d)
}

func TestJournalThatDoesNotFit(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	testkit.Register(t, s.URL, "alice")
	path := s.Journal()
	old, err := os.ReadFile(path) //nolint:gosec // a temporary file
	if err != nil {
		t.Fatal(err)
	}
	testkit.Register(t, s.URL, "bob")
	refused := func(what string) {
		t.Helper()
		if err := s.Restart(t); !errors.Is(err, journal.ErrLost) || !strings.Contains(err.Error(), "journal forget") {
			t.Fatalf("%s: %v", what, err)
		}
	}
	if err := os.WriteFile(path, old, 0o600); err != nil {
		t.Fatal(err)
	}
	refused("an older copy")
	if err := os.Rename(path, filepath.Join(t.TempDir(), "elsewhere")); err != nil {
		t.Fatal(err)
	}
	refused("no file")
	if _, err := os.Stat(path); err == nil {
		t.Error("a new file was made")
	}
	if err := s.Store.ForgetJournal(t.Context()); err != nil {
		t.Fatal(err)
	}
	restart(t, s)
	testkit.Register(t, s.URL, "carol")
	if n := lines(t, path); n != 1 {
		t.Errorf("%d entries in the new file", n)
	}
}

// The file is no more trusted than a client: whoever can write to it cannot
// take over an account.
func TestForgedJournalEntries(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	d := testkit.Register(t, s.URL, "alice")
	want := state(t, d)
	_, thiefKey := newCode(t)
	thief, forged := prepareReset(t, d.Acc, s.URL, thiefKey)
	l := thief.Acc.Next(t, nil, thief.Entry(true))
	id := d.Acc.ID.String()
	for _, e := range []*journal.Entry{
		{Type: journal.List, UserID: id, List: l.List, ListSig: l.Sig},
		{
			Type: journal.Reset, UserID: id, List: forged.List, ListSig: forged.SignedList.Sig, Records: []wire.Bytes{forged.Record},
			Statement: forged.Reset.Statement, StatementSig: testkit.Random(len(forged.Reset.Sig)),
			IntroToken: testkit.Random(32), IntroVer: 2, ContactHash: testkit.Random(32), ContactVer: 2,
		},
		{Type: journal.Delete, UserID: id, StatementTS: 1, StatementSig: testkit.Random(len(l.Sig))},
		{Type: journal.Register, UserID: testkitUser(t, s), AIK: d.Acc.AIK.PublicKey(), List: d.Acc.RawList, ListSig: d.Acc.ListSig, Records: []wire.Bytes{d.Rec}},
		{Type: journal.Intro, UserID: id, IntroToken: testkit.Random(32), IntroVer: 5000},
		{Type: journal.List, UserID: "../x"},
		{Type: "x", UserID: id},
		// These are not signed, and must not stop the server either.
		{Type: journal.Intro, UserID: id, IntroVer: 2},
		{Type: journal.Contact, UserID: id, ContactVer: 2},
		{Type: journal.Contact, UserID: id, ContactVer: 2, ContactHash: testkit.Random(32), Until: math.MaxInt64},
		{Type: journal.Contact, UserID: id, ContactVer: 2, ContactHash: testkit.Random(32), Until: math.MinInt64},
		{Type: journal.List, UserID: id},
		{Type: journal.Reset, UserID: id},
	} {
		b, err := e.Encode()
		if err != nil {
			t.Fatal(err)
		}
		s.Exec(t, `INSERT INTO journal_outbox (user_id, entry) VALUES ($1, $2)`, id, b)
	}
	restart(t, s) // they are in the file now
	s.Exec(t, `DELETE FROM server_settings WHERE name = 'journal_position'`)
	restart(t, s)
	got := state(t, d)
	if got.ListVersion != want.ListVersion || got.IntroTokenVer != 1 || !bytes.Equal(got.AccountFP, want.AccountFP) {
		t.Errorf("%+v, want %+v", got, want)
	}
	if n := s.Count(t, `SELECT count(*) FROM accounts`); n != 1 {
		t.Errorf("%d accounts", n)
	}
}

// testkitUser returns the id of an account that does not exist here.
func testkitUser(t *testing.T, s *testkit.Server) string {
	t.Helper()
	d, _ := testkit.NewAccount(t, s.URL, "mallory")
	return d.Acc.ID.String()
}

// Without a journal, the phone repairs its account itself: it repeats the reset
// that the server lacks and then sends its current list (§14.2).
func TestAccountRepairsItself(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.JournalFile = "" })
	first := testkit.Register(t, s.URL, "alice")
	restore := s.Backup(t)

	_, key := newCode(t)
	phone, reset := prepareReset(t, first.Acc, s.URL, key)
	sendReset(phone, reset).Want(t, 200, "")
	resetState := state(t, phone)
	if resetState.IntroTokenVer != 101 {
		t.Fatalf("%+v", resetState)
	}
	// The next phone takes over with the code, as a fresh installation does:
	// 100 versions and ids further (§3.5). Then it links a PC.
	a := phone.Acc
	next := testkit.NewDevice(t, s.URL, a, a.List.NextDeviceID+99)
	body := restoreBody(a.Next(t, func(l *account.List) { l.Version += 99; l.NextDeviceID = next.ID + 1 }, next.Entry(true)))
	body.Record, body.SignedManifest = next.Rec, next.Manifest(1)
	next.Call(http.MethodPost, "/v2/account/restore", body).Want(t, 204, "")
	a.Accept(t, body.SignedList)
	pc := testkit.NewDevice(t, s.URL, a, next.ID+1)
	l := a.Next(t, nil, next.Entry(true), pc.Entry(false))
	next.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}).Want(t, 204, "")
	a.Accept(t, l)
	want := state(t, next)

	restore()
	restart(t, s)
	if r := next.Call(http.MethodGet, "/v2/account/state", nil); r.Status == 200 {
		t.Fatal("the backup knows the new phone")
	}
	sendReset(phone, reset).Want(t, 200, "")
	heal := restoreBody(l)
	heal.Record, heal.SignedManifest = next.Rec, next.Manifest(1)
	next.Call(http.MethodPost, "/v2/account/restore", heal).Want(t, 400, wire.CodeInvalidPayload) // no record of the PC
	heal.Records = []wire.Bytes{pc.Rec}
	next.Call(http.MethodPost, "/v2/account/restore", heal).Want(t, 204, "")
	next.Call(http.MethodPost, "/v2/account/restore", heal).Want(t, 204, "")
	got := state(t, next)
	if got.ListVersion != want.ListVersion || !bytes.Equal(got.ListHash, want.ListHash) || !bytes.Equal(got.AccountFP, want.AccountFP) || got.ManifestID != 2 {
		t.Errorf("%+v, want %+v", got, want)
	}
	if st := state(t, pc); st.ManifestID != 0 {
		t.Errorf("the PC: %+v", st)
	}
	pc.Call(http.MethodPut, "/v2/devices/self/prekeys", &wire.PutPrekeys{V: wire.Version, SignedManifest: pc.Manifest(1)}).Want(t, 204, "")
	first.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
}
