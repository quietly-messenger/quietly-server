package httpapi_test

import (
	"bytes"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"github.com/quietly-messenger/quietly-server/internal/live"
	"github.com/quietly-messenger/quietly-server/internal/settings"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

// behindProxy lets tests speak from any source address.
func behindProxy(c *settings.Settings) {
	c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
}

func TestSendFetchAck(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")

	var sent []*testkit.Message
	for i, size := range []int{4 << 10, 8 << 10, 16 << 10, 64 << 10} {
		m := testkit.To(bob, size)
		*m.Quiet = i%2 == 1
		m.Send(t, s.URL).Want(t, 202, "")
		sent = append(sent, m)
	}
	got := bob.Fetch()
	if len(got.Messages) != len(sent) || got.Remaining != 0 || got.Gap != nil {
		t.Fatalf("got %d messages, %d remaining, gap %v", len(got.Messages), got.Remaining, got.Gap)
	}
	for i, e := range got.Messages {
		if !bytes.Equal(e.Sealed, sent[i].Sealed) || e.Quiet != *sent[i].Quiet || e.Tier != "contact" || len(e.ID) != 26 {
			t.Errorf("message %d came back as %+v", i, e)
		}
		if ttl := time.Duration(e.TTLExpiresAt-e.ServerTS) * time.Millisecond; ttl != 30*24*time.Hour {
			t.Errorf("ttl %v", ttl)
		}
	}
	// Until it is acknowledged, a message comes again.
	var two wire.Messages
	bob.Call(http.MethodGet, "/v2/messages?limit=3", nil).Want(t, 200, "").JSON(t, &two)
	if len(two.Messages) != 3 || two.Remaining != 1 {
		t.Fatalf("limit 3: %d messages, %d remaining", len(two.Messages), two.Remaining)
	}
	// Somebody else's acknowledgement does nothing and tells nothing.
	eve := testkit.Register(t, s.URL, "eve")
	eve.AckAll(got)
	bob.AckAll(&two)
	bob.AckAll(&two)
	if left := bob.Fetch(); len(left.Messages) != 1 || left.Messages[0].ID != got.Messages[3].ID {
		t.Fatalf("wrong messages left: %d", len(left.Messages))
	}
	ids := make([]string, 101)
	for i := range ids {
		ids[i] = got.Messages[0].ID
	}
	bob.Call(http.MethodPost, "/v2/messages/ack", &wire.AckMessages{V: wire.Version, IDs: ids}).Want(t, 400, wire.CodeInvalidPayload)
	bob.Call(http.MethodGet, "/v2/messages?limit=0", nil).Want(t, 400, wire.CodeInvalidPayload)
}

func TestSubmissionShape(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	for _, size := range []int{0, 100, 4095, 4097, 32 << 10} {
		testkit.To(bob, size).Send(t, s.URL).Want(t, 400, wire.CodeInvalidPayload)
	}
	testkit.To(bob, 64<<10+1).Send(t, s.URL).Want(t, 413, wire.CodePayloadTooLarge)
	m := testkit.To(bob, 4<<10)
	m.Quiet = nil
	m.Send(t, s.URL).Want(t, 400, wire.CodeInvalidPayload)
	m = testkit.To(bob, 4<<10)
	m.V = "quietly/1"
	m.Send(t, s.URL).Want(t, 400, wire.CodeVersionMismatch)
}

// Everything that is wrong on the recipient's side has to look the same.
func TestOneAnswerForEveryRecipientFailure(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	eve := testkit.Register(t, s.URL, "eve")
	var first *testkit.Response
	for name, change := range map[string]func(*testkit.Message){
		"wrong token":      func(m *testkit.Message) { m.Token = testkit.Random(32) },
		"no token":         func(m *testkit.Message) { m.Token = nil },
		"long token":       func(m *testkit.Message) { m.Token = append(bytes.Clone(m.Token), 0) },
		"token hash":       func(m *testkit.Message) { m.Token = testkit.Hash(m.Token) },
		"token of another": func(m *testkit.Message) { m.Token = eve.Acc.Contact },
		"unknown device":   func(m *testkit.Message) { m.Recipient.DeviceID = 9 },
		"device 0":         func(m *testkit.Message) { m.Recipient.DeviceID = 0 },
		"unknown account":  func(m *testkit.Message) { m.Recipient.UserID = "00000000-0000-8000-8000-000000000000" },
		"no such id":       func(m *testkit.Message) { m.Recipient.UserID = "bob" },
	} {
		m := testkit.To(bob, 4<<10)
		change(m)
		r := m.Send(t, s.URL).Want(t, 403, wire.CodeDeliveryRejected)
		if first == nil {
			first = r
		}
		if !bytes.Equal(r.Body, first.Body) {
			t.Errorf("%s: %s differs from %s", name, r.Body, first.Body)
		}
	}
	if len(bob.Fetch().Messages) != 0 {
		t.Fatal("something was delivered")
	}
}

func TestFirstContact(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	eve := testkit.Register(t, s.URL, "eve")

	m := testkit.Intro(t, bob, 8<<10)
	r := m.Send(t, s.URL).Want(t, 202, "")
	// The same blob gives the same answer and no second copy, also with
	// another proof, and also after it was fetched and acknowledged.
	if again := m.Send(t, s.URL).Want(t, 202, ""); !bytes.Equal(again.Body, r.Body) {
		t.Fatalf("%s, then %s", r.Body, again.Body)
	}
	got := bob.Fetch()
	if len(got.Messages) != 1 || got.Messages[0].Tier != "intro" {
		t.Fatalf("queue: %+v", got)
	}
	bob.AckAll(got)
	m.Prove(t, bob, time.Now().Add(-time.Minute))
	if again := m.Send(t, s.URL).Want(t, 202, ""); !bytes.Equal(again.Body, r.Body) {
		t.Fatalf("after the ack: %s, then %s", r.Body, again.Body)
	}
	if n := len(bob.Fetch().Messages); n != 0 {
		t.Fatalf("%d copies after the ack", n)
	}

	testkit.Intro(t, bob, 64<<10).Send(t, s.URL).Want(t, 413, wire.CodePayloadTooLarge)
	m = testkit.Intro(t, bob, 4<<10)
	m.Pow = nil
	m.Send(t, s.URL).Want(t, 400, wire.CodePowInvalid)
	m.Prove(t, bob, time.Now().Add(-11*time.Minute))
	m.Send(t, s.URL).Want(t, 400, wire.CodePowStale)
	m.Prove(t, bob, time.Now().Add(11*time.Minute))
	m.Send(t, s.URL).Want(t, 400, wire.CodePowStale)

	// A proof is for one blob, one recipient and one time. With four bits a
	// wrong one passes by chance now and then, so look at many.
	passed := 0
	for range 200 {
		m := testkit.Intro(t, eve, 4<<10)
		m.Recipient.UserID, m.Token = bob.Acc.ID.String(), bob.Acc.IntroToken
		if m.Send(t, s.URL).Status == 202 {
			passed++
		}
	}
	if passed > 40 {
		t.Fatalf("%d of 200 proofs for somebody else were accepted", passed)
	}
}

func TestQueuesAreSeparateAndReportGaps(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.IntroQueueMax, c.ContactQueueMax = 3, 5 })
	bob := testkit.Register(t, s.URL, "bob")
	for range 3 {
		testkit.Intro(t, bob, 4<<10).Send(t, s.URL).Want(t, 202, "")
	}
	// A stranger does not learn that the queue is full, not even by asking again.
	full := testkit.Intro(t, bob, 4<<10)
	var first, second wire.MessageAccepted
	full.Send(t, s.URL).Want(t, 202, "").JSON(t, &first)
	full.Send(t, s.URL).Want(t, 202, "").JSON(t, &second)
	if first.ID == "" || first.ServerTS == 0 || first != second {
		t.Errorf("answers for a full queue: %+v and %+v", first, second)
	}
	// Strangers cannot push out contacts.
	for range 5 {
		testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 202, "")
	}
	for range 2 {
		testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 429, wire.CodeQueueFull)
	}
	got := bob.Fetch()
	if len(got.Messages) != 8 || got.Gap == nil || got.Gap.Contact != 2 || got.Gap.Intro != 1 || got.Gap.Since > got.Gap.Until {
		t.Fatalf("%d messages, gap %+v", len(got.Messages), got.Gap)
	}
	ack := func(gap int64) {
		t.Helper()
		bob.Call(http.MethodPost, "/v2/messages/ack", &wire.AckMessages{V: wire.Version, Gap: gap}).Want(t, 204, "")
	}
	// Another refusal comes in before the device confirms: it must not be lost.
	testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 429, wire.CodeQueueFull)
	ack(got.Gap.ID)
	again := bob.Fetch()
	if again.Gap == nil || again.Gap.Contact != 3 {
		t.Fatalf("the later refusal is gone: %+v", again.Gap)
	}
	ack(again.Gap.ID)
	if g := bob.Fetch().Gap; g != nil {
		t.Fatalf("gap is still there: %+v", g)
	}
	bob.AckAll(got)
	testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 202, "")
}

func TestQueueLimitHoldsUnderConcurrency(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.ContactQueueMax = 5 })
	bob := testkit.Register(t, s.URL, "bob")
	var wg sync.WaitGroup
	var ok atomic.Int32
	for range 20 {
		m := testkit.To(bob, 4<<10)
		wg.Go(func() {
			if m.Send(t, s.URL).Status == 202 {
				ok.Add(1)
			}
		})
	}
	wg.Wait()
	if n := len(bob.Fetch().Messages); ok.Load() != 5 || n != 5 {
		t.Fatalf("%d accepted, %d queued, limit 5", ok.Load(), n)
	}
}

func TestRatesPerAccountAndAddress(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { behindProxy(c); c.ContactPerMinute, c.IntroPerHour = 20, 8 })
	bob := testkit.Register(t, s.URL, "bob")
	eve := testkit.Register(t, s.URL, "eve")
	send := func(to *testkit.Device, from string) int {
		m := testkit.To(to, 4<<10)
		m.Source = from
		return m.Send(t, s.URL).Status
	}
	count := func(to *testkit.Device, from string) (n int) {
		for range 8 {
			if send(to, from) == 202 {
				n++
			}
		}
		return n
	}
	// One address gets a quarter; changing the address within a /64 does not
	// help, and four addresses use up the whole.
	if n := count(bob, "2001:db8::1"); n != 5 {
		t.Fatalf("one address got %d of 20", n)
	}
	if send(bob, "2001:db8::2") != 429 {
		t.Fatal("another address of the same /64 got more")
	}
	for i := range 3 {
		if n := count(bob, fmt.Sprintf("198.51.100.%d", i)); n != 5 {
			t.Fatalf("address %d got %d", i, n)
		}
	}
	if send(bob, "198.51.100.77") != 429 {
		t.Fatal("the account's own limit does not hold")
	}
	// Strangers have a separate allowance, and so does every account.
	m := testkit.Intro(t, bob, 4<<10)
	m.Source = "198.51.100.77"
	m.Send(t, s.URL).Want(t, 202, "")
	if send(eve, "2001:db8::1") != 202 {
		t.Fatal("bob's limit counts for eve")
	}
	r := testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 429, wire.CodeRateLimited)
	if r.Header.Get("Retry-After") == "" {
		t.Error("no Retry-After on a rate limit")
	}
}

func TestTokenRotation(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	tokens := [][]byte{bob.Acc.Contact, testkit.Random(32), testkit.Random(32)}
	rotate := func(to int, stop bool) {
		t.Helper()
		bob.Call(http.MethodPut, "/v2/account/contact-token", &wire.PutContactToken{
			V: wire.Version, Hash: testkit.Hash(tokens[to]), Ver: uint32(to) + 1, StopPrevious: stop,
		}).Want(t, 204, "")
	}
	works := func(i int) bool {
		m := testkit.To(bob, 4<<10)
		m.Token = tokens[i]
		return m.Send(t, s.URL).Status == 202
	}
	rotate(1, false)
	if !works(0) || !works(1) {
		t.Fatal("the overlap does not work")
	}
	s.Exec(t, `UPDATE old_contact_tokens SET valid_until = now() - interval '1 second'`)
	if works(0) || !works(1) {
		t.Fatal("an expired token works, or the current one does not")
	}
	rotate(2, true)
	if works(1) || !works(2) {
		t.Fatal(`"stop now" does not work`)
	}
	// A new intro token replaces the old one at once.
	m := testkit.Intro(t, bob, 4<<10)
	bob.Call(http.MethodPut, "/v2/account/intro-token", &wire.PutIntroToken{V: wire.Version, Token: testkit.Random(32), Ver: 2}).Want(t, 204, "")
	m.Send(t, s.URL).Want(t, 403, wire.CodeDeliveryRejected)
}

func TestExpiredMessagesAreGone(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 202, "")
	s.Exec(t, `UPDATE envelopes SET expires_at = now() - interval '1 second'`)
	if got := bob.Fetch(); len(got.Messages) != 0 || got.Remaining != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestLargeQueueComesInParts(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.ContactPerMinute = 1000 })
	bob := testkit.Register(t, s.URL, "bob")
	const n = 80 // 5 MB
	for range n {
		testkit.To(bob, 64<<10).Send(t, s.URL).Want(t, 202, "")
	}
	total := 0
	for {
		got := bob.Fetch()
		total += len(got.Messages)
		if got.Remaining != n-total {
			t.Fatalf("after %d messages %d remain", total, got.Remaining)
		}
		bob.AckAll(got)
		if got.Remaining == 0 {
			break
		}
		if len(got.Messages) != 64 {
			t.Fatalf("one answer holds %d messages", len(got.Messages))
		}
	}
	if total != n {
		t.Fatalf("got %d of %d", total, n)
	}
}

func TestSocket(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	if sock, status := testkit.Dial(t, s.URL, "/v2/ws", nil); sock != nil || status != 401 {
		t.Fatal("a socket without a signature")
	}
	h := bob.Sign(http.MethodGet, "/v2/ws", nil)
	h.Set("Origin", "https://evil.example")
	if sock, _ := testkit.Dial(t, s.URL, "/v2/ws", h); sock != nil {
		t.Fatal("a browser page got a socket")
	}

	testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 202, "")
	sock := bob.Connect()
	sock.Quiet(200 * time.Millisecond) // the backlog is fetched, not pushed
	bob.AckAll(bob.Fetch())

	m := testkit.To(bob, 4<<10)
	m.Send(t, s.URL).Want(t, 202, "")
	f := sock.Next("message")
	if !bytes.Equal(f.Envelope.Sealed, m.Sealed) || f.Envelope.Tier != "contact" {
		t.Fatalf("wrong envelope %+v", f.Envelope)
	}
	write := func(f live.Frame) {
		t.Helper()
		if err := sock.Conn.WriteJSON(f); err != nil {
			t.Fatal(err)
		}
	}
	write(live.Frame{Type: "ack", IDs: []string{f.Envelope.ID}})
	write(live.Frame{Type: "ping"})
	sock.Next("pong")
	if n := len(bob.Fetch().Messages); n != 0 {
		t.Fatalf("%d messages after the ack", n)
	}
	write(live.Frame{Type: "ack", IDs: []string{"x"}})
	if e := sock.Next("error"); e.Code != wire.CodeInvalidPayload {
		t.Fatalf("%+v", e)
	}
	write(live.Frame{Type: "dance"})
	sock.Next("error")

	// The server's pings keep it open for longer than the idle timeout.
	sock.Quiet(3500 * time.Millisecond)
	select {
	case <-sock.Closed:
		t.Fatal("an idle but living connection was closed")
	default:
	}

	// A second connection replaces the first.
	second := bob.Connect()
	sock.WaitClosed()
	testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 202, "")
	second.Next("message")
}

func TestSocketFlood(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	sock := testkit.Register(t, s.URL, "bob").Connect()
	for range 500 {
		if sock.Conn.WriteJSON(live.Frame{Type: "ping"}) != nil {
			break
		}
	}
	sock.WaitClosed()

	// Ping frames of the WebSocket protocol count too.
	sock = testkit.Register(t, s.URL, "eve").Connect()
	for range 500 {
		if sock.Conn.WriteControl(websocket.PingMessage, nil, time.Now().Add(time.Second)) != nil {
			break
		}
	}
	sock.WaitClosed()
}

func TestRemovedDeviceLosesItsConnection(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	p := testkit.Register(t, s.URL, "alice")
	a := p.Acc
	pc := testkit.NewDevice(t, s.URL, a, 2)
	phone := p.Connect()
	put := func(l wire.SignedList, recs ...wire.Bytes) {
		t.Helper()
		p.Call(http.MethodPut, "/v2/device-list", &wire.PutDeviceList{V: wire.Version, SignedList: l, Records: recs}).Want(t, 204, "")
		a.Accept(t, l)
	}
	put(a.Next(t, nil, p.Entry(true), pc.Entry(false)), pc.Rec)
	if f := phone.Next("account"); f.ListVersion != 2 {
		t.Fatalf("%+v", f)
	}
	computer := pc.Connect()
	toPC := testkit.To(pc, 4<<10)
	toPC.Send(t, s.URL).Want(t, 202, "")
	computer.Next("message")

	put(a.Next(t, nil, p.Entry(true)))
	computer.WaitClosed()
	phone.Next("account")
	if n := s.Count(t, `SELECT count(*) FROM envelopes`); n != 0 {
		t.Errorf("%d messages for the removed device are left", n)
	}
	testkit.To(pc, 4<<10).Send(t, s.URL).Want(t, 403, wire.CodeDeliveryRejected)
}

func TestDeliveryJitter(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, func(c *settings.Settings) { c.DeliveryJitter = 300 * time.Millisecond })
	bob := testkit.Register(t, s.URL, "bob")
	sock := bob.Connect()
	for range 5 {
		testkit.To(bob, 4<<10).Send(t, s.URL).Want(t, 202, "")
	}
	// What is held back counts as remaining, so that nobody takes the queue
	// for empty and deletes prekeys too early (§4.4).
	if got := bob.Fetch(); len(got.Messages)+got.Remaining != 5 {
		t.Fatalf("%d + %d", len(got.Messages), got.Remaining)
	}
	for range 5 {
		sock.Next("message")
	}
	if got := bob.Fetch(); len(got.Messages) != 5 {
		t.Fatalf("%d messages after the hold", len(got.Messages))
	}
}
