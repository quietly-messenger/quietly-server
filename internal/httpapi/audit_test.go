package httpapi_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/home"
	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// Regression tests for the findings of the audit of January 2027.

// stall sends the headers and the first byte of a signed request now, and the
// rest of its body when finish is called.
func stall(t *testing.T, url, method, path string, h http.Header, body []byte) (finish func() *testkit.Response) {
	t.Helper()
	pr, pw := io.Pipe()
	req, err := http.NewRequestWithContext(t.Context(), method, url+path, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.Header, req.ContentLength = h, int64(len(body))
	done := make(chan *testkit.Response, 1)
	go func() {
		defer close(done)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		done <- &testkit.Response{Status: res.StatusCode, Header: res.Header, Body: b}
	}()
	_, _ = pw.Write(body[:1])
	time.Sleep(200 * time.Millisecond) // until the server waits for the body
	return func() *testkit.Response {
		t.Helper()
		_, _ = pw.Write(body[1:])
		_ = pw.Close()
		r := <-done
		if r == nil {
			t.FailNow()
		}
		return r
	}
}

// Anybody can sign a restore or a reset with a key of their own and name any
// device. That must not use up the nonces of that device.
func TestStrangersCannotUseUpTheNoncesOfADevice(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	alice := testkit.Register(t, s.URL, "alice")
	fake := testkit.NewDevice(t, s.URL, &testkit.Account{ID: alice.Acc.ID, Host: alice.Acc.Host}, 1)
	body := testkit.JSON(t, &wire.Restore{V: wire.Version, Record: fake.Rec})
	jobs := make(chan struct{})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range jobs {
				r := testkit.Do(t, http.MethodPost, s.URL+"/v2/account/restore", fake.Sign(http.MethodPost, "/v2/account/restore", body), body)
				if r.Status/100 != 4 || r.Code() == wire.CodeRateLimited {
					t.Errorf("forged restore: %d %s", r.Status, r.Body)
				}
			}
		})
	}
	for range 4200 { // more than a device may use
		jobs <- struct{}{}
	}
	close(jobs)
	wg.Wait()
	alice.Call(http.MethodGet, "/v2/messages", nil).Want(t, 200, "")
}

// A request that began before the device was removed changes nothing after it.
func TestRemovedDeviceCannotFinishARequest(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	phone := testkit.Register(t, s.URL, "alice")
	a := phone.Acc
	pc := testkit.NewDevice(t, s.URL, a, 2)
	l := a.Next(t, nil, phone.Entry(true), pc.Entry(false))
	phone.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: []wire.Bytes{pc.Rec}}).Want(t, 204, "")
	a.Accept(t, l)

	evil := testkit.Random(32)
	start := func(path string, v any) func() *testkit.Response {
		body := testkit.JSON(t, v)
		return stall(t, s.URL, http.MethodPut, path, pc.Sign(http.MethodPut, path, body), body)
	}
	contact := start("/v2/account/contact-token", &wire.PutContactToken{V: wire.Version, Hash: evil, Ver: 2, StopPrevious: true})
	intro := start("/v2/account/intro-token", &wire.PutIntroToken{V: wire.Version, Token: evil, Ver: 2})
	phone.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: a.Next(t, nil, phone.Entry(true))}).Want(t, 204, "")

	contact().Want(t, 403, wire.CodeDeviceRevoked)
	intro().Want(t, 403, wire.CodeDeviceRevoked)
	if n := s.Count(t, `SELECT count(*) FROM accounts WHERE contact_hash = $1 OR intro_token = $1`, evil); n != 0 {
		t.Error("a removed device replaced a token")
	}
}

// The time of a request counts when its body is complete. Otherwise a repeat
// whose body dribbles in would outlive the memory of its nonce.
func TestTimeIsCheckedAfterTheBody(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.AuthSkew = time.Second })
	alice := testkit.Register(t, s.URL, "alice")
	const path = "/v2/devices/self/wake"
	body := testkit.JSON(t, &wire.PutWake{V: wire.Version, Hash: testkit.Random(32)})
	finish := stall(t, s.URL, http.MethodPut, path, alice.Sign(http.MethodPut, path, body), body)
	time.Sleep(1100 * time.Millisecond)
	finish().Want(t, 401, wire.CodeTimestampOutOfWindow)
}

func TestNoSuccessForARestoreThatIsNone(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	alice := testkit.Register(t, s.URL, "alice")
	fake := testkit.NewDevice(t, s.URL, alice.Acc, 1)
	in := restoreBody(wire.SignedList{List: alice.Acc.RawList, Sig: testkit.Random(5)})
	in.Record = fake.Rec
	if r := fake.Call(http.MethodPost, "/v2/account/restore", in); r.Status/100 != 4 {
		t.Errorf("a stranger's restore: %d", r.Status)
	}
}

// Lowering the limit must not keep people from removing devices.
func TestLoweredDeviceLimit(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.MaxDevices = 2 })
	first := testkit.Register(t, s.URL, "alice")
	a := first.Acc
	// An account from before the limit was lowered.
	var more []account.ListEntry
	for i := uint16(2); i <= 4; i++ {
		d := testkit.NewDevice(t, s.URL, a, i)
		more = append(more, d.Entry(false))
		s.Exec(t, `INSERT INTO account_devices (user_id, device_id, record) VALUES ($1,$2,$3)`, a.ID.String(), int(i), d.Rec)
	}
	l := a.Next(t, nil, append([]account.ListEntry{first.Entry(true)}, more...)...)
	s.Exec(t, `UPDATE accounts SET list = $1, list_sig = $2, list_version = 2, next_device_id = 5`, []byte(l.List), []byte(l.Sig))
	a.Accept(t, l)
	put := func(l wire.SignedList, records ...wire.Bytes) *testkit.Response {
		return first.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: records})
	}
	fifth := testkit.NewDevice(t, s.URL, a, 5)
	put(a.Next(t, nil, append(append([]account.ListEntry{first.Entry(true)}, more...), fifth.Entry(false))...), fifth.Rec).
		Want(t, 409, wire.CodeDeviceLimitReached)
	l = a.Next(t, nil, append([]account.ListEntry{first.Entry(true)}, more...)...) // the refresh every 30 days
	put(l).Want(t, 204, "")
	a.Accept(t, l)
	put(a.Next(t, nil, append([]account.ListEntry{first.Entry(true)}, more[:2]...)...)).Want(t, 204, "")
}

// The answer for a deleted account carries its key history, which can take
// megabytes, and nobody has to prove anything to get it.
func TestAnswersForDeletedAccountsAreMetered(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.LookupsPerHour = 3 })
	alice := testkit.Register(t, s.URL, "alice")
	alice.DeleteAccount().Want(t, 204, "")
	for range 3 {
		alice.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 403, wire.CodeDeviceRevoked)
	}
	alice.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 429, wire.CodeRateLimited)
}

func TestOtherMethods(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.RequestsPerMinute = 2 })
	for range 2 {
		testkit.Do(t, http.MethodDelete, s.URL+"/v2/server", nil, nil).Want(t, 404, wire.CodeNotFound)
	}
	testkit.Do(t, http.MethodDelete, s.URL+"/v2/server", nil, nil).Want(t, 429, wire.CodeRateLimited)
}

// A subscriber with a /48 has 65536 networks of the size that is metered.
func TestManyNetworksOfOneSubscriber(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) {
		c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
		c.RequestsPerMinute = 2
	})
	get := func(source string) int {
		return testkit.Do(t, http.MethodGet, s.URL+"/v2/server", http.Header{"X-Forwarded-For": {source}}, nil).Status
	}
	passed := 0
	for i := range 64 {
		if get(fmt.Sprintf("2001:db8:1:%x::1", i)) == 200 {
			passed++
		}
	}
	if passed < 32 || passed > 34 {
		t.Errorf("%d requests of one /48 passed, want 32", passed)
	}
	if get("2001:db8:2::1") != 200 {
		t.Error("another network is affected")
	}
}

// If a message arrives between the last fetch and its ack, and the reminders
// were used up before, the phone still hears about it and about what follows.
func TestWakeAfterPartOfTheQueue(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	sock, _ := wakeSocket(t, bob)
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Next("wake")
	for range 3 {
		s.Exec(t, `UPDATE account_devices SET wake_next = now()`)
		sock.Next("wake")
	}
	all := bob.Fetch()
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	bob.AckAll(all)
	sock.Next("wake") // a new round, because the reminders were over (§14.3)
	sock.Quiet(shortly)
	if n := s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_next > now() AND wake_next <= now() + interval '30 seconds'`); n != 1 {
		t.Fatal("no wake is planned")
	}
	s.Exec(t, `UPDATE account_devices SET wake_next = now()`)
	sock.Next("wake")
	// With reminders again.
	if n := s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_count = 1 AND wake_next > now() + interval '14 minutes'`); n != 1 {
		t.Error("no reminder is planned")
	}
}

// A message that is held back for the jitter keeps its wake, whatever else
// happens to the device while it is held.
func TestJitterLosesNoWake(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.DeliveryJitter = time.Second })
	for i := range 12 {
		bob := testkit.Register(t, s.URL, fmt.Sprintf("bob%d", i))
		if i%2 == 0 {
			s.Exec(t, `UPDATE account_devices SET intro_wake_last = now() WHERE user_id = $1`, bob.Acc.ID.String())
		}
		testkit.Intro(t, bob, 4096).Send(t, s.URL).Want(t, 202, "")
		testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	}
	time.Sleep(1500 * time.Millisecond)
	if n := s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_count = 0 AND wake_next IS NULL`); n != 0 {
		t.Errorf("%d of 12 devices lost the wake for a contact", n)
	}
	if n := s.Count(t, `SELECT count(*) FROM account_devices WHERE intro_wake_last IS NULL AND intro_wake_next IS NULL`); n != 0 {
		t.Errorf("%d of 12 devices lost the wake for a stranger", n)
	}
}

// subscribed registers an account whose device uses a push provider.
func subscribed(t *testing.T, s *testkit.Server, name string) (*testkit.Device, *testkit.Distributor) {
	t.Helper()
	d, up := testkit.Register(t, s.URL, name), testkit.NewDistributor(t)
	in := up.Subscription()
	d.PutPush(in)
	in.Activation = up.Next("activate").Value
	if !d.PutPush(in) {
		t.Fatal("not active")
	}
	return d, up
}

// One endpoint that answers slowly holds up nobody else's wakes.
func TestSlowPushEndpoint(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob, up := subscribed(t, s, "bob")
	release := make(chan struct{})
	var requests atomic.Int32
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		<-release
		w.WriteHeader(http.StatusCreated)
	}))
	t.Cleanup(slow.Close)
	t.Cleanup(func() { close(release) })
	var eves []*testkit.Device
	for i := range 20 {
		eve, _ := subscribed(t, s, fmt.Sprintf("eve%d", i))
		eves = append(eves, eve)
	}
	// On another host name than bob's, like another provider.
	url := strings.Replace(slow.URL, "127.0.0.1", "localhost", 1)
	s.Exec(t, `UPDATE account_devices SET push_endpoint = $1 WHERE user_id <> $2`, url, bob.Acc.ID.String())
	for _, eve := range eves {
		testkit.To(eve, 4096).Send(t, s.URL).Want(t, 202, "")
	}
	time.Sleep(300 * time.Millisecond)
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	select {
	case <-up.Got:
	case <-time.After(2 * time.Second):
		t.Error("bob's wake waits for somebody else's endpoint")
	}
	if n := requests.Load(); n != 4 {
		t.Errorf("%d requests to one host at once, want 4", n)
	}
}

func TestAckOfStrangeIDs(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	for _, id := range []string{"\x00" + strings.Repeat("A", 25), strings.Repeat("a", 26), strings.Repeat("U", 26)} {
		bob.Call(http.MethodPost, "/v2/messages/ack", &wire.AckMessages{V: wire.Version, IDs: []string{id}}).
			Want(t, 400, wire.CodeInvalidPayload)
	}
}

// Everybody locks the device before its messages.
func TestAckWhileTheAccountGoes(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	for i := range 12 {
		bob := testkit.Register(t, s.URL, fmt.Sprintf("bob%d", i))
		for range 30 {
			testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
		}
		s.Exec(t, `UPDATE account_devices SET gap_seq = 1, gap_since = now(), gap_until = now(), gap_contact = 1`)
		m := bob.Fetch()
		var wg sync.WaitGroup
		for k := range 6 {
			in := &wire.AckMessages{V: wire.Version, Gap: 1}
			for _, e := range m.Messages[k*5 : k*5+5] {
				in.IDs = append(in.IDs, e.ID)
			}
			wg.Go(func() {
				if r := bob.Call(http.MethodPost, "/v2/messages/ack", in); r.Status >= 500 {
					t.Errorf("ack: %d %s", r.Status, r.Body)
				}
			})
		}
		wg.Go(func() { bob.DeleteAccount().Want(t, 204, "") })
		wg.Wait()
	}
}

// Bytes that were announced and never came do not count against the recipient.
func TestAnnouncedBytesAreGivenBack(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { behindProxy(c); c.AttachmentDayBytes = 8 << 20 })
	bob := testkit.Register(t, s.URL, "bob")
	u := testkit.NewUpload(s.URL, testkit.Object(t, 600_000))
	u.Source = "198.51.100.1"
	u.Create(t, bob, bob.Acc.Contact).Want(t, 201, "")
	for a := range 4 {
		for range 8 { // four times what one address may use
			c, err := new(net.Dialer).DialContext(t.Context(), "tcp", strings.TrimPrefix(s.URL, "http://"))
			if err != nil {
				t.Fatal(err)
			}
			_, _ = fmt.Fprintf(c, "PUT /v2/attachments/parts/0 HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 198.51.100.%d\r\nX-Quietly-Object: %s\r\nX-Quietly-Write-Key: %s\r\nContent-Length: 524288\r\n\r\n",
				a+1, wire.EncodeBytes(u.ID), wire.EncodeBytes(u.WriteKey))
			_ = c.(*net.TCPConn).CloseWrite()
			_, _ = bufio.NewReader(c).ReadString('\n')
			_ = c.Close()
		}
	}
	for n := range u.Parts {
		u.Put(t, n, u.Part(n)).Want(t, 204, "")
	}
}

// Uploads that nobody continues block their recipient only for a short time.
func TestIdleUploadsAreForgotten(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, behindProxy)
	bob := testkit.Register(t, s.URL, "bob")
	object := testkit.Object(t, 1)
	var first *testkit.Upload
	create := func(i int) *testkit.Response {
		u := testkit.NewUpload(s.URL, object)
		u.Source = fmt.Sprintf("198.51.100.%d", i)
		r := u.Create(t, bob, bob.Acc.Contact)
		if r.Status == 201 && i%2 == 1 {
			u.Put(t, 0, u.Part(0)).Want(t, 204, "")
			if first == nil {
				first = u
			}
		}
		return r
	}
	full := false
	for i := 1; i < 100 && !full; i++ {
		full = create(i).Status == 429
	}
	if !full {
		t.Fatal("no limit")
	}
	s.Exec(t, `UPDATE attachments SET touched_at = touched_at - interval '31 minutes'`)
	create(200).Want(t, 201, "")
	// Sending the same part again does not bring one back.
	before := s.Count(t, `SELECT count(*) FROM attachments WHERE touched_at > now() - interval '30 minutes'`)
	first.Put(t, 0, first.Part(0)).Want(t, 204, "")
	if n := s.Count(t, `SELECT count(*) FROM attachments WHERE touched_at > now() - interval '30 minutes'`); n != before {
		t.Error("a repeated part counts as activity")
	}
	// They can still be finished.
	first.Call(t, http.MethodPost, "/complete", nil).Want(t, 204, "")
}

func TestStoredBytesUnderConcurrency(t *testing.T) {
	t.Parallel()
	const mb = 1 << 20
	for name, change := range map[string]func(*settings.Settings){
		"account": func(c *settings.Settings) { c.AttachmentLiveBytes = 3 * mb },
		"server":  func(c *settings.Settings) { c.AttachmentAllBytes = 3 * mb },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := testkit.Start(t, func(c *settings.Settings) { behindProxy(c); change(c) })
			bob := testkit.Register(t, s.URL, "bob")
			object := testkit.Object(t, 900_000)
			var wg sync.WaitGroup
			for i := range 20 {
				wg.Go(func() {
					u := testkit.NewUpload(s.URL, object)
					u.Source = fmt.Sprintf("198.51.100.%d", i)
					if u.Create(t, bob, bob.Acc.Contact).Status != 201 {
						return
					}
					for n := range u.Parts {
						u.Put(t, n, u.Part(n))
					}
				})
			}
			wg.Wait()
			if got := s.Count(t, `SELECT coalesce(sum(stored), 0) FROM attachments`); got > 3*mb || got == 0 {
				t.Errorf("stored %d with a limit of %d", got, 3*mb)
			}
		})
	}
}

// Wakes do not wait until the attachment directory was compared with the
// database, which can take minutes.
func TestWakesDoNotWaitForTheSweep(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	s.Stop()
	time.Sleep(200 * time.Millisecond)
	bob := testkit.Register(t, s.URL, "bob")
	// The sweep hangs on a table that is locked.
	tx, err := s.Pool.Begin(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(s.Files, "objects", "00", strings.Repeat("00", 32))
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	cfg := testkit.Settings()
	cfg.AttachmentDir, cfg.Hosts = s.Files, []string{"x.example"}
	srv, err := home.New(context.Background(), cfg, s.Pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(context.Background(), `LOCK TABLE attachments IN ACCESS EXCLUSIVE MODE`); err != nil {
		t.Fatal(err)
	}
	s.Exec(t, `UPDATE account_devices SET wake_next = now() WHERE user_id = $1`, bob.Acc.ID.String())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.Run(ctx); close(done) }()
	deadline := time.Now().Add(5 * time.Second)
	for s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_next IS NOT NULL`) > 0 {
		if time.Now().After(deadline) {
			t.Error("the wakes wait")
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = tx.Rollback(context.Background())
	deadline = time.Now().Add(5 * time.Second)
	for _, err := os.Stat(dir); err == nil && time.Now().Before(deadline); _, err = os.Stat(dir) {
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := os.Stat(dir); err == nil {
		t.Error("the sweep did not remove a stray object")
	}
	cancel()
	<-done
	srv.Close()
}

// An account can register push endpoints on many host names, and get new devices
// for more of them. That holds up nobody's wakes either.
func TestManyPushEndpointsOfOneAccount(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob, up := subscribed(t, s, "bob")
	ln, err := new(net.ListenConfig).Listen(t.Context(), "tcp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var connections atomic.Int32
	go func() { // takes connections and says nothing
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			connections.Add(1)
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	eve := testkit.Register(t, s.URL, "eve")
	a, refused := eve.Acc, 0
	put := func(l wire.SignedList, records ...wire.Bytes) {
		eve.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: records}).Want(t, 204, "")
		a.Accept(t, l)
	}
	for i := range 4 {
		d := testkit.NewDevice(t, s.URL, a, uint16(2+i))
		put(a.Next(t, nil, eve.Entry(true), d.Entry(false)), d.Rec)
		for h := range 10 {
			url := fmt.Sprintf("http://127.0.%d.%d:%d/", i+1, h+1, ln.Addr().(*net.TCPAddr).Port)
			in := up.Subscription()
			in.Endpoint = &url
			if d.Call(http.MethodPut, "/v2/devices/self/push", in).Status == 429 {
				refused++
			}
		}
		put(a.Next(t, nil, eve.Entry(true)))
	}
	if refused != 20 {
		t.Errorf("%d of 40 registrations refused, want 20", refused)
	}
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	select {
	case <-up.Got:
	case <-time.After(2 * time.Second):
		t.Error("bob is not woken")
	}
	if n := connections.Load(); n > 1 {
		t.Errorf("%d connections at once for one account", n)
	}
}

// A wake that was decided and could not be sent is not forgotten: not by a
// restart, and not if the provider is out of order for a while.
func TestUnsentPushes(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob, up := subscribed(t, s, "bob")
	s.Stop()
	time.Sleep(200 * time.Millisecond)
	testkit.Intro(t, bob, 4096).Send(t, s.URL).Want(t, 202, "")
	// The state after the server was stopped during the push.
	s.Exec(t, `UPDATE account_devices SET wake_pending = true, intro_wake_next = NULL, intro_wake_last = now()`)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { s.Home.Run(ctx); close(done) }()
	up.Next("wake")
	for deadline := time.Now().Add(5 * time.Second); s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_pending`) > 0; {
		if time.Now().After(deadline) {
			t.Fatal("not noted as sent")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done

	// An answer to an earlier wake does not confirm a later one.
	k := db.DeviceKey{UserID: bob.Acc.ID.String(), DeviceID: bob.ID}
	now := time.Now()
	s.Exec(t, `UPDATE account_devices SET wake_pending = true, intro_wake_next = NULL, wake_seq = 7`)
	if err := s.Store.WakeConfirmed(t.Context(), k, 6); err != nil {
		t.Fatal(err)
	}
	if pending, seq, err := s.Store.WakePending(t.Context(), k, now); err != nil || !pending || seq != 7 {
		t.Fatalf("pending %v, wake %d, %v", pending, seq, err)
	}
	for _, started := range []bool{true, false} {
		if lost, err := s.Store.PendingPushes(t.Context(), now, !started); err != nil || len(lost) != 1 {
			t.Fatalf("%d pushes to repeat, %v", len(lost), err)
		}
	}
	if err := s.Store.WakeConfirmed(t.Context(), k, 7); err != nil {
		t.Fatal(err)
	}
	planned := func() int {
		return s.Count(t, `SELECT count(*) FROM account_devices WHERE intro_wake_next > now() AND wake_next IS NULL`)
	}
	if err := s.Store.WakeAgain(t.Context(), k, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if planned() != 0 {
		t.Error("planned again although the last wake arrived")
	}
	s.Exec(t, `UPDATE account_devices SET wake_pending = true, intro_wake_next = NULL`)
	if err := s.Store.WakeAgain(t.Context(), k, now, now.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if planned() != 1 {
		t.Error("not planned again")
	}
}

// What one device can make the server send is limited, and the wake comes later.
func TestPushLimit(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob, up := subscribed(t, s, "bob")
	limited := func() bool {
		return s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_pending AND intro_wake_next > now() + interval '59 minutes'`) == 1
	}
	testkit.Intro(t, bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sent := 0
	for deadline := time.Now().Add(20 * time.Second); !limited(); {
		if time.Now().After(deadline) {
			t.Fatal("no limit, or the wake was forgotten")
		}
		s.Exec(t, `UPDATE account_devices SET intro_wake_next = now() WHERE intro_wake_next IS NULL AND NOT wake_pending`)
		select {
		case <-up.Got:
			sent++
		case <-time.After(20 * time.Millisecond):
		}
	}
	if sent != 60 {
		t.Errorf("%d pushes in an hour", sent)
	}
}

// The same reset several times at once is one reset and its repeats.
func TestResetRunsIntoItsRepeat(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	for i := range 10 {
		alice := testkit.Register(t, s.URL, fmt.Sprintf("alice%d", i))
		_, key := newCode(t)
		fresh, in := prepareReset(t, alice.Acc, s.URL, key)
		var wg sync.WaitGroup
		for range 6 {
			wg.Go(func() { sendReset(fresh, in).Want(t, 200, "") })
		}
		wg.Wait()
	}
}

// A phone that was replaced by a restore cannot finish the deletion of the
// account.
func TestReplacedPhoneCannotDelete(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	phone := testkit.Register(t, s.URL, "alice")
	a := phone.Acc
	body := testkit.JSON(t, a.DeleteStatement(t, a.AIK, time.Now()))
	finish := stall(t, s.URL, http.MethodDelete, "/v2/account", phone.Sign(http.MethodDelete, "/v2/account", body), body)
	fresh := testkit.NewDevice(t, s.URL, a, 2)
	in := restoreBody(a.Next(t, nil, fresh.Entry(true)))
	in.Record, in.SignedManifest = fresh.Rec, fresh.Manifest(1)
	fresh.Call(http.MethodPost, "/v2/account/restore", in).Want(t, 204, "")
	if r := finish(); r.Status/100 != 4 {
		t.Errorf("deletion by the replaced phone: %d", r.Status)
	}
	fresh.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 200, "")
}

// Somebody who does not read what they asked for can keep only a few large
// answers in the server's memory.
func TestLargeAnswersAtOnce(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.ContactPerMinute = 10_000 })
	bob := testkit.Register(t, s.URL, "bob")
	for range 70 {
		testkit.To(bob, 64<<10).Send(t, s.URL).Want(t, 202, "")
	}
	const path = "/v2/messages?limit=500"
	host := strings.TrimPrefix(s.URL, "http://")
	for range 8 {
		c, err := new(net.Dialer).DialContext(t.Context(), "tcp", host)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
		_ = c.(*net.TCPConn).SetReadBuffer(4096)
		_, _ = fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: %s\r\n", path, host)
		_ = bob.Sign(http.MethodGet, path, nil).Write(c)
		_, _ = fmt.Fprint(c, "\r\n")
		if line, _ := bufio.NewReaderSize(c, 16).ReadString(' '); line != "HTTP/1.1 " {
			t.Fatalf("answer %q", line)
		}
	}
	bob.Call(http.MethodGet, path, nil).Want(t, 429, wire.CodeRateLimited)
	bob.Call(http.MethodGet, "/v2/messages?limit=1", nil).Want(t, 200, "") // small ones still work
}
