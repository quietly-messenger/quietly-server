package httpapi_test

import (
	"net/http"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

const shortly = 300 * time.Millisecond // several scans

func wakeSocket(t *testing.T, d *testkit.Device) (sock *testkit.Socket, token []byte) {
	t.Helper()
	token = testkit.Random(32)
	d.PutWake(token).Want(t, 204, "")
	sock, status := testkit.DialWake(t, d.URL, token)
	if sock == nil {
		t.Fatalf("no wake socket: %d", status)
	}
	return sock, token
}

func quietly(m *testkit.Message) *testkit.Message {
	*m.Quiet = true
	return m
}

func TestWakeSocket(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	sock, _ := wakeSocket(t, bob)
	sock.Quiet(shortly)

	// A burst is one event, and quiet messages are none.
	quietly(testkit.To(bob, 4096)).Send(t, s.URL).Want(t, 202, "")
	sock.Quiet(shortly)
	for range 5 {
		testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	}
	f := sock.Next("wake")
	if f.V != "" || f.Envelope != nil {
		t.Errorf("the frame says more than wake: %+v", f)
	}
	sock.Quiet(shortly)

	// A reminder comes when it is due.
	s.Exec(t, `UPDATE account_devices SET wake_next = now()`)
	sock.Next("wake")
	sock.Quiet(shortly)

	// Nothing until the queue was drained, or the phone has stopped halfway.
	all := bob.Fetch()
	some := *all
	some.Messages = all.Messages[:3]
	bob.AckAll(&some)
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Quiet(shortly)
	s.Exec(t, `UPDATE account_devices SET wake_next = now()`)
	sock.Next("wake")
	bob.AckAll(bob.Fetch())
	// A reminder that is due for an empty queue is dropped.
	s.Exec(t, `UPDATE account_devices SET wake_next = now()`)
	sock.Quiet(shortly)
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Next("wake")
}

func TestNoWakeForAConnectedDevice(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	sock, _ := wakeSocket(t, bob)
	live := bob.Connect()
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	e := live.Next("message").Envelope
	sock.Quiet(shortly)
	// It did not confirm the message in time: the connection may be dead.
	s.Exec(t, `UPDATE account_devices SET wake_next = now()`)
	sock.Next("wake")

	if err := live.Conn.WriteJSON(map[string]any{"type": "ack", "ids": []string{e.ID}}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for s.Count(t, `SELECT count(*) FROM envelopes`) > 0 {
		if time.Now().After(deadline) {
			t.Fatal("not acknowledged")
		}
		time.Sleep(5 * time.Millisecond)
	}
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	live.Next("message")
	sock.Quiet(shortly)
}

// A wake that the phone did not confirm is repeated when its socket comes
// back, and one that it confirmed is not.
func TestPendingWake(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	token := testkit.Random(32)
	bob.PutWake(token).Want(t, 204, "")
	pending := func(want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_pending`) != want {
			if time.Now().After(deadline) {
				t.Fatalf("wake_pending does not become %d", want)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}

	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "") // no socket
	pending(1)
	sock, _ := testkit.DialWake(t, s.URL, token)
	sock.Next("wake")
	pending(0)
	sock, _ = testkit.DialWake(t, s.URL, token)
	sock.Quiet(shortly)

	// If the messages were read on another way, there is nothing to say.
	_ = sock.Conn.Close()
	bob.AckAll(bob.Fetch())
	time.Sleep(50 * time.Millisecond) // until the server noticed the end
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	pending(1)
	bob.AckAll(bob.Fetch())
	sock, _ = testkit.DialWake(t, s.URL, token)
	sock.Quiet(shortly)
}

// confirmed waits until the server knows that the last wake arrived.
func confirmed(t *testing.T, s *testkit.Server) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_pending`) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the wake was not confirmed")
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// After the last reminder, a phone that comes back hears once more about what
// waits, but not every time.
func TestNewRoundOfWakes(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	sock, token := wakeSocket(t, bob)
	again := func() {
		t.Helper()
		_ = sock.Conn.Close()
		sock, _ = testkit.DialWake(t, s.URL, token)
	}
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Next("wake")
	confirmed(t, s)
	again()
	sock.Quiet(shortly) // a reminder is planned
	for range 3 {
		s.Exec(t, `UPDATE account_devices SET wake_next = now()`)
		sock.Next("wake")
	}
	confirmed(t, s)
	again()
	sock.Next("wake")
	confirmed(t, s)
	again()
	sock.Quiet(shortly)
	if n := s.Count(t, `SELECT count(*) FROM account_devices WHERE wake_count = 1 AND wake_next > now() + interval '14 minutes'`); n != 1 {
		t.Error("no reminder is planned")
	}

	// Nothing that is worth a wake waits.
	bob.AckAll(bob.Fetch())
	quietly(testkit.To(bob, 4096)).Send(t, s.URL).Want(t, 202, "")
	testkit.Intro(t, bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Next("wake") // for the stranger
	s.Exec(t, `UPDATE account_devices SET wake_next = NULL, intro_wake_next = NULL, wake_pending = false`)
	again()
	sock.Quiet(shortly)
}

func TestWakeForStrangers(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	sock, _ := wakeSocket(t, bob)
	testkit.Intro(t, bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Next("wake")
	if n := s.Count(t, `SELECT count(*) FROM account_devices WHERE intro_wake_next IS NOT NULL OR wake_next IS NOT NULL`); n != 0 {
		t.Error("a reminder is planned")
	}
	// Once per hour, even if everything was read, and the next one at its end.
	bob.AckAll(bob.Fetch())
	testkit.Intro(t, bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Quiet(shortly)
	if n := s.Count(t, `SELECT count(*) FROM account_devices WHERE intro_wake_next = intro_wake_last + interval '1 hour'`); n != 1 {
		t.Error("no wake is planned for the end of the hour")
	}
	// Contacts are not held up by it.
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Next("wake")
	s.Exec(t, `UPDATE account_devices SET intro_wake_last = intro_wake_last - interval '1 hour', intro_wake_next = intro_wake_next - interval '1 hour'`)
	sock.Next("wake")
	sock.Quiet(shortly)
	bob.AckAll(bob.Fetch())
	s.Exec(t, `UPDATE account_devices SET intro_wake_last = now() - interval '61 minutes'`)
	testkit.Intro(t, bob, 4096).Send(t, s.URL).Want(t, 202, "")
	sock.Next("wake")
}

func TestWakeTokenLife(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	refused := func(token []byte) {
		t.Helper()
		if sock, status := testkit.DialWake(t, s.URL, token); sock != nil || status != 403 {
			t.Errorf("token works: status %d", status)
		}
	}
	refused(testkit.Random(32))
	refused(nil)
	bob.Call(http.MethodPut, "/v2/devices/self/wake", &wire.PutWake{V: wire.Version, Hash: testkit.Random(31)}).
		Want(t, 400, wire.CodeInvalidPayload)

	first, token := wakeSocket(t, bob)
	bob.PutWake(token).Want(t, 204, "") // a repeat changes nothing
	first.Quiet(50 * time.Millisecond)
	second, _ := testkit.DialWake(t, s.URL, token)
	first.WaitClosed() // one socket per token
	third, newToken := wakeSocket(t, bob)
	second.WaitClosed()
	refused(token)

	// It carries nothing else: whoever talks is thrown out.
	_ = third.Conn.WriteMessage(1, []byte(`{"type":"ack"}`))
	third.WaitClosed()

	phone, _ := testkit.DialWake(t, s.URL, newToken)
	bob.PutWake(nil).Want(t, 204, "")
	phone.WaitClosed()
	refused(newToken)

	gone, lastToken := wakeSocket(t, bob)
	bob.DeleteAccount().Want(t, 204, "")
	gone.WaitClosed()
	refused(lastToken)
}

func TestPush(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	active := func() bool {
		t.Helper()
		var st wire.AccountState
		bob.Call(http.MethodGet, "/v2/account/state", nil).Want(t, 200, "").JSON(t, &st)
		return st.PushActive
	}
	var info wire.ServerInfo
	testkit.Get(t, s.URL+"/v2/server").Want(t, 200, "").JSON(t, &info)
	if len(info.VAPIDKey) != 65 {
		t.Errorf("VAPID key has %d bytes", len(info.VAPIDKey))
	}

	up := testkit.NewDistributor(t)
	in := up.Subscription()
	if bob.PutPush(in) || active() {
		t.Fatal("used before the app returned the value")
	}
	hello := up.Next("activate")
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	select {
	case m := <-up.Got:
		t.Fatalf("an endpoint that is not active got %+v", m)
	case <-time.After(shortly):
	}
	bob.AckAll(bob.Fetch())

	in.Activation = testkit.Random(32)
	bob.Call(http.MethodPut, "/v2/devices/self/push", in).Want(t, 409, wire.CodeConflict)
	in.Activation = hello.Value
	for range 2 { // the answer to the first may have been lost
		if !bob.PutPush(in) || !active() {
			t.Fatal("not active")
		}
	}
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	if m := up.Next("wake"); m.Size != hello.Size || len(m.Value) != 0 {
		t.Errorf("wake %+v, activation had %d bytes", m, hello.Size)
	}
	select {
	case m := <-up.Got:
		t.Fatalf("a second push for one burst: %+v", m)
	case <-time.After(shortly):
	}

	// The provider forgot the endpoint while the app is locked: the wake socket
	// takes over, and the app sees that it has to register again.
	token := testkit.Random(32)
	bob.PutWake(token).Want(t, 204, "")
	bob.AckAll(bob.Fetch())
	up.Status.Store(http.StatusGone)
	testkit.To(bob, 4096).Send(t, s.URL).Want(t, 202, "")
	deadline := time.Now().Add(5 * time.Second)
	for active() {
		if time.Now().After(deadline) {
			t.Fatal("the dead endpoint is still in use")
		}
		time.Sleep(10 * time.Millisecond)
	}
	sock, _ := testkit.DialWake(t, s.URL, token)
	sock.Next("wake")

	// An activation value works for the subscription that it was sent to.
	up.Status.Store(http.StatusCreated)
	in.Activation = nil
	bob.PutPush(in)
	value := up.Next("activate").Value
	other := testkit.NewDistributor(t).Subscription()
	other.Activation = value
	bob.Call(http.MethodPut, "/v2/devices/self/push", other).Want(t, 409, wire.CodeConflict)
	in.Activation = value
	if !bob.PutPush(in) {
		t.Fatal("not active")
	}
	sock.WaitClosed() // whoever has push holds no socket
	if bob.PutPush(&wire.PutPush{V: wire.Version}) || active() {
		t.Error("not removed")
	}
}

func TestPushRefusals(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	bob := testkit.Register(t, s.URL, "bob")
	for name, change := range map[string]func(*wire.PutPush){
		"link-local": func(p *wire.PutPush) { u := "http://169.254.169.254/up"; p.Endpoint = &u },
		"scheme":     func(p *wire.PutPush) { u := "ftp://push.example/up"; p.Endpoint = &u },
		"key":        func(p *wire.PutPush) { p.P256DH = testkit.Random(65) },
		"auth":       func(p *wire.PutPush) { p.Auth = nil },
	} {
		in := testkit.NewDistributor(t).Subscription()
		change(in)
		if r := bob.Call(http.MethodPut, "/v2/devices/self/push", in); r.Code() != wire.CodeInvalidPayload {
			t.Errorf("%s: %d %s", name, r.Status, r.Code())
		}
	}
	// A device cannot make the server write to addresses of its choice all day.
	in := testkit.NewDistributor(t).Subscription()
	for range 10 {
		bob.PutPush(in)
	}
	bob.Call(http.MethodPut, "/v2/devices/self/push", in).Want(t, 429, wire.CodeRateLimited)
}
