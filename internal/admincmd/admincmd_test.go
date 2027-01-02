package admincmd_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/admincmd"
	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/testkit"
)

func TestRegistrationCommand(t *testing.T) {
	t.Parallel()
	store := db.New(testkit.Pool(t))
	run := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := (&admincmd.Command{Store: store, Stdout: &out, Stderr: &bytes.Buffer{}}).Run(context.Background(), args)
		return strings.TrimSpace(out.String()), err
	}
	if out, err := run("registration", "show"); err != nil || out != "invite" {
		t.Fatalf("a new server shows %q, %v", out, err)
	}
	for _, mode := range []string{"open", "closed", "invite"} {
		if _, err := run("registration", mode); err != nil {
			t.Fatal(err)
		}
		if out, _ := run("registration", "show"); out != mode {
			t.Fatalf("after %s it shows %s", mode, out)
		}
	}
	for _, args := range [][]string{{}, {"registration"}, {"registration", "everyone"}, {"invite"}, {"invite", "revoke"}, {"invite", "list", "x"}, {"invite", "create", "x"}, {"invite", "create", "--code", "x"}, {"journal"}, {"journal", "forget", "x"}, {"x", "y"}} {
		if _, err := run(args...); !errors.Is(err, admincmd.ErrUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

func TestJournalForget(t *testing.T) {
	t.Parallel()
	store := db.New(testkit.Pool(t))
	if err := store.SetJournalPosition(t.Context(), []byte("{}")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := (&admincmd.Command{Store: store, Stdout: &out, Stderr: &out}).Run(t.Context(), []string{"journal", "forget"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.JournalPosition(t.Context()); !errors.Is(err, db.ErrNotFound) {
		t.Errorf("the position is still there: %v", err)
	}
}

func TestInviteCommands(t *testing.T) {
	t.Parallel()
	store := db.New(testkit.Pool(t))
	run := func(args ...string) (stdout, stderr string, err error) {
		var out, notes bytes.Buffer
		cmd := &admincmd.Command{Store: store, Stdout: &out, Stderr: &notes, Host: "chat.example.org"}
		err = cmd.Run(context.Background(), append([]string{"invite"}, args...))
		return out.String(), notes.String(), err
	}
	out, notes, err := run("create")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if _, err := account.ParseCode(lines[0], account.InviteCodeSize); err != nil || len(lines) != 2 ||
		lines[1] != "quietly-invite:chat.example.org#"+lines[0] {
		t.Fatalf("create printed %q", out)
	}
	if strings.Contains(notes, lines[0]) || strings.Contains(notes, "labels") {
		t.Errorf("notes: %s", notes)
	}
	if _, notes, err = run("create", "--uses", "100", "--expires", "90d", "--label", "football team"); err != nil || !strings.Contains(notes, "labels") {
		t.Errorf("no warning about the label: %q, %v", notes, err)
	}
	list, _, err := run("list")
	rows := strings.Split(strings.TrimSpace(list), "\n")
	if err != nil || len(rows) != 3 || !strings.Contains(rows[2], "football team") || strings.Contains(list, lines[0]) {
		t.Fatalf("list printed %q, %v", list, err)
	}
	id := strings.Fields(rows[1])[0]
	if _, _, err := run("revoke", id); err != nil {
		t.Error(err)
	}
	if _, _, err := run("revoke", id); err == nil {
		t.Error("revoked twice")
	}
	if list, _, _ = run("list"); strings.Contains(list, id) {
		t.Error("the revoked invite is still listed")
	}
	for _, args := range [][]string{
		{"--uses", "0"}, {"--uses", "101"}, {"--expires", "91d"}, {"--expires", "0d"}, {"--expires", "-7d"}, {"--expires", "soon"},
		{"--expires", "999999999999d"}, {"--label", "two\nlines"}, {"--label", strings.Repeat("x", 101)},
	} {
		if out, _, err := run(append([]string{"create"}, args...)...); err == nil || out != "" {
			t.Errorf("%v: %q, %v", args, out, err)
		}
	}
}
