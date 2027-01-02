package admincmd_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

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
	if out, err := run("registration", "show"); err != nil || out != "closed" {
		t.Fatalf("a new server shows %q, %v", out, err)
	}
	for _, mode := range []string{"open", "closed"} {
		if _, err := run("registration", mode); err != nil {
			t.Fatal(err)
		}
		if out, _ := run("registration", "show"); out != mode {
			t.Fatalf("after %s it shows %s", mode, out)
		}
	}
	for _, args := range [][]string{{}, {"registration"}, {"registration", "everyone"}, {"invite"}, {"x", "y"}} {
		if _, err := run(args...); !errors.Is(err, admincmd.ErrUsage) {
			t.Errorf("%v: %v", args, err)
		}
	}
}
