package httpapi_test

import (
	"context"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
	"github.com/quietly-messenger/quietly-server/internal/wire"
)

func TestInvites(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	s.Exec(t, `DELETE FROM server_settings WHERE name = 'registration_mode'`) // a new server
	var info wire.ServerInfo
	testkit.Get(t, s.URL+"/v2/server").JSON(t, &info)
	if info.Registration != "invite" {
		t.Fatalf("a new server is %q", info.Registration)
	}
	invite := func(uses int, life time.Duration) []byte {
		t.Helper()
		code := testkit.Random(16)
		err := s.Store.CreateInvite(context.Background(),
			&db.Invite{ID: testkitID(), UsesLeft: uses, Expires: time.Now().Add(life)}, testkit.Hash(code))
		if err != nil {
			t.Fatal(err)
		}
		return code
	}
	register := func(name string, code []byte) *testkit.Response {
		t.Helper()
		d, in := testkit.NewAccount(t, s.URL, name)
		testkit.SolvePow(t, s.URL, in)
		in.Invite = code
		return d.Call(http.MethodPost, "/v2/accounts", in)
	}

	// Everything that is wrong with a code gives one answer.
	good := invite(1, time.Hour)
	var refusals []string
	for name, code := range map[string][]byte{
		"missing": nil, "unknown": testkit.Random(16), "expired": invite(1, -time.Second), "short": good[:15], "hash": testkit.Hash(good),
	} {
		r := register("alice", code)
		if r.Status != 403 || r.Code() != wire.CodeInviteInvalid {
			t.Errorf("%s: %d %s", name, r.Status, r.Code())
		}
		refusals = append(refusals, string(r.Body))
	}
	register("alice", good).Want(t, 201, "")
	// Used up, and no trace of it is left.
	refusals = append(refusals, string(register("bob", good).Want(t, 403, wire.CodeInviteInvalid).Body))
	for _, body := range refusals {
		if body != refusals[0] {
			t.Errorf("different answers: %s and %s", refusals[0], body)
		}
	}
	if n := s.Count(t, `SELECT count(*) FROM invites WHERE expires_at > now()`); n != 0 {
		t.Errorf("%d invites left", n)
	}

	// A taken username does not spend the invite.
	code := invite(1, time.Hour)
	register("alice", code).Want(t, 409, wire.CodeUsernameTaken)
	register("bob", code).Want(t, 201, "")

	// Guessing costs a proof of work each time, and closed means closed.
	d, in := testkit.NewAccount(t, s.URL, "carol")
	testkit.SolvePow(t, s.URL, in)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 403, wire.CodeInviteInvalid)
	in.Invite = invite(1, time.Hour)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 400, wire.CodePowStale)
	if err := s.Store.SetRegistrationMode(context.Background(), "closed"); err != nil {
		t.Fatal(err)
	}
	testkit.SolvePow(t, s.URL, in)
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 403, wire.CodeRegistrationClosed)
	// An open server does not spend the code.
	if err := s.Store.SetRegistrationMode(context.Background(), "open"); err != nil {
		t.Fatal(err)
	}
	d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 201, "")
	if n := s.Count(t, `SELECT count(*) FROM invites WHERE expires_at > now()`); n != 1 {
		t.Errorf("%d invites left, want 1", n)
	}
}

func testkitID() string { return wire.EncodeBytes(testkit.Random(8)) }

func TestInviteUsesAreCounted(t *testing.T) {
	t.Parallel()
	s := testkit.Start(t, nil)
	if err := s.Store.SetRegistrationMode(context.Background(), "invite"); err != nil {
		t.Fatal(err)
	}
	code := testkit.Random(16)
	if err := s.Store.CreateInvite(context.Background(),
		&db.Invite{ID: "x", UsesLeft: 3, Expires: time.Now().Add(time.Hour)}, testkit.Hash(code)); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	var made, refused atomic.Int32
	for _, name := range strings.Fields("ann ben cat dan eve fay gus hal") {
		d, in := testkit.NewAccount(t, s.URL, name)
		testkit.SolvePow(t, s.URL, in)
		in.Invite = code
		wg.Go(func() {
			switch r := d.Call(http.MethodPost, "/v2/accounts", in); r.Code() {
			case "":
				made.Add(1)
			case wire.CodeInviteInvalid:
				refused.Add(1)
			default:
				t.Errorf("%d %s", r.Status, r.Body)
			}
		})
	}
	wg.Wait()
	if made.Load() != 3 || refused.Load() != 5 {
		t.Errorf("%d accounts and %d refusals for an invite with 3 uses", made.Load(), refused.Load())
	}
}

// Neither the code nor its hash may reach the log or the answer.
func TestInviteIsNotLogged(t *testing.T) { //nolint:paralleltest // replaces the logger
	var log syncBuffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&log, &slog.HandlerOptions{Level: slog.LevelDebug})))
	defer slog.SetDefault(old)
	s := testkit.Start(t, nil)
	if err := s.Store.SetRegistrationMode(context.Background(), "invite"); err != nil {
		t.Fatal(err)
	}
	d, in := testkit.NewAccount(t, s.URL, "alice")
	testkit.SolvePow(t, s.URL, in)
	in.Invite = testkit.Random(16)
	r := d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 403, wire.CodeInviteInvalid)
	testkit.SolvePow(t, s.URL, in)
	s.Exec(t, `DROP TABLE invites`) // now the error of the database goes to the log
	r2 := d.Call(http.MethodPost, "/v2/accounts", in).Want(t, 500, wire.CodeInternalError)
	if !strings.Contains(log.String(), "request failed") {
		t.Fatal("the error was not logged")
	}
	for _, where := range []string{log.String(), string(r.Body), string(r2.Body)} {
		for _, secret := range [][]byte{in.Invite, testkit.Hash(in.Invite)} {
			if strings.Contains(where, wire.EncodeBytes(secret)) || strings.Contains(where, string(secret)) {
				t.Errorf("the invite shows up in %s", where)
			}
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.b.Reset()
}
