package admincmd

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/quietly-messenger/quietly-crypto/account"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/registry"
)

// Limits of §13.1.
const (
	maxUses    = 100
	maxExpires = 90 * 24 * time.Hour
	maxLabel   = 100
)

func (c *Command) invite(ctx context.Context, args []string) error {
	switch {
	case len(args) >= 1 && args[0] == "create":
		return c.createInvite(ctx, args[1:])
	case len(args) == 1 && args[0] == "list":
		return c.listInvites(ctx)
	case len(args) == 2 && args[0] == "revoke":
		err := c.Store.RevokeInvite(ctx, args[1])
		if errors.Is(err, db.ErrNotFound) {
			return fmt.Errorf("there is no invite %q", args[1])
		}
		if err == nil {
			_, err = fmt.Fprintln(c.Stdout, "revoked")
		}
		return err
	}
	return c.usage()
}

func (c *Command) createInvite(ctx context.Context, args []string) error {
	f := flag.NewFlagSet("invite create", flag.ContinueOnError)
	f.SetOutput(c.Stderr)
	f.Usage = func() { _ = c.usage() }
	uses := f.Int("uses", 1, "")
	expires := f.String("expires", "7d", "")
	label := f.String("label", "", "")
	if f.Parse(args) != nil {
		return ErrUsage
	}
	if f.NArg() > 0 {
		return c.usage()
	}
	if *uses < 1 || *uses > maxUses {
		return fmt.Errorf("--uses must be from 1 to %d", maxUses)
	}
	life, err := parseLife(*expires)
	if err != nil {
		return err
	}
	if len(*label) > maxLabel || strings.ContainsFunc(*label, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return fmt.Errorf("--label must be one line of at most %d bytes", maxLabel)
	}
	if *label != "" {
		c.note("do not put names into labels: together with the day an account was created, a label says who was invited")
	}

	code, text, err := account.NewCode(account.InviteCodeSize)
	if err != nil {
		return err
	}
	hash := sha256.Sum256(code)
	inv := &db.Invite{ID: strings.ToLower(rand.Text()[:8]), UsesLeft: *uses, Expires: time.Now().Add(life), Label: *label}
	if err := c.Store.CreateInvite(ctx, inv, hash[:]); err != nil {
		return err
	}
	if _, err := fmt.Fprintln(c.Stdout, text); err != nil {
		return err
	}
	if c.Host != "" {
		if _, err := fmt.Fprintf(c.Stdout, "quietly-invite:%s#%s\n", c.Host, text); err != nil {
			return err
		}
	} else {
		c.note("SERVER_HOSTS is not set, so there is no invite link")
	}
	c.note(fmt.Sprintf("invite %s, %d use(s), until %s; the code is shown only now", inv.ID, inv.UsesLeft, stamp(inv.Expires)))
	if mode, err := registry.CurrentMode(ctx, c.Store); err == nil && mode != registry.ModeInvite {
		c.note(fmt.Sprintf("registration is %s: invites count only after \"admin registration invite\"", mode))
	}
	return nil
}

// parseLife reads a duration such as 12h or 7d.
func parseLife(s string) (time.Duration, error) {
	var d time.Duration
	var err error
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var days int
		days, err = strconv.Atoi(n)
		if days > 1000 {
			days = 1000
		}
		d = time.Duration(days) * 24 * time.Hour
	} else {
		d, err = time.ParseDuration(s)
	}
	if err != nil || d < time.Minute || d > maxExpires {
		return 0, errors.New("--expires must be a time such as 12h or 7d, at most 90d")
	}
	return d, nil
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

func (c *Command) listInvites(ctx context.Context) error {
	all, err := c.Store.Invites(ctx)
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(c.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "ID\tUSES LEFT\tEXPIRES\tLABEL")
	for _, i := range all {
		_, _ = fmt.Fprintf(w, "%s\t%d\t%s\t%s\n", i.ID, i.UsesLeft, stamp(i.Expires), i.Label)
	}
	return w.Flush()
}

// note prints something for the operator that is not part of the output.
func (c *Command) note(s string) { _, _ = fmt.Fprintln(c.Stderr, s) }
