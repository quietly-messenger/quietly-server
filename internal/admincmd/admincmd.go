// Package admincmd implements "quietly-server admin", the operator's commands
// (api/v2/PROTOCOL.md §13.2). They talk to the database and not to the running
// server: there is no administrative endpoint that somebody could attack.
package admincmd

import (
	"context"
	"errors"
	"fmt"
	"io"

	"github.com/quietly-messenger/quietly-server/internal/db"
	"github.com/quietly-messenger/quietly-server/internal/registry"
)

const usage = `usage:
  quietly-server admin registration show | open | invite | closed
  quietly-server admin invite create [--uses 1] [--expires 7d] [--label TEXT]
  quietly-server admin invite list
  quietly-server admin invite revoke <id>
  quietly-server admin journal forget
`

// ErrUsage means that the command line was not understood; the usage text was
// printed.
var ErrUsage = errors.New("unknown command")

// Command runs operator commands.
type Command struct {
	Store  *db.Store
	Stdout io.Writer
	Stderr io.Writer
	// Host is the name of this server in invite links, or "".
	Host string
}

// Run executes the arguments after "admin".
func (c *Command) Run(ctx context.Context, args []string) error {
	if len(args) == 2 && args[0] == "registration" {
		return c.registration(ctx, args[1])
	}
	if len(args) >= 1 && args[0] == "invite" {
		return c.invite(ctx, args[1:])
	}
	if len(args) == 2 && args[0] == "journal" && args[1] == "forget" {
		if err := c.Store.ForgetJournal(ctx); err != nil {
			return err
		}
		_, err := fmt.Fprintln(c.Stdout, "the next start applies every entry of the journal that it finds")
		return err
	}
	return c.usage()
}

func (c *Command) usage() error {
	_, _ = io.WriteString(c.Stderr, usage)
	return ErrUsage
}

func (c *Command) registration(ctx context.Context, arg string) error {
	if arg == "show" {
		mode, err := registry.CurrentMode(ctx, c.Store)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintln(c.Stdout, mode)
		return err
	}
	mode, err := registry.ParseMode(arg)
	if err != nil {
		return c.usage()
	}
	if err := c.Store.SetRegistrationMode(ctx, string(mode)); err != nil {
		return err
	}
	_, err = fmt.Fprintf(c.Stdout, "registration is now %s; running servers follow at once\n", mode)
	return err
}
