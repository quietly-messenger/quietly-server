package journal

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/db"
)

// flushTimeout bounds writing entries. It does not end with the request: the
// change is committed already.
const flushTimeout = 15 * time.Second

// Journal moves entries from the database to the file.
type Journal struct {
	store *db.Store
	mu    sync.Mutex // one writer
	file  *file
}

// Apply applies an entry to the database. applied is false if the entry says
// nothing new. ErrRefused means that it does not hold or does not fit.
type Apply func(ctx context.Context, e *Entry) (applied bool, err error)

// ErrRefused is wrapped by an Apply for an entry that cannot be applied.
var ErrRefused = errors.New("entry refused")

// ErrLost means that the database has been written together with another
// journal, or with one that went on further.
var ErrLost = errors.New("the journal does not go with the database")

func lost(path, what string) error {
	return fmt.Errorf(`%w: %s (%s). If the file is elsewhere, put it back or correct JOURNAL_FILE. `+
		`If it is lost, or if the backup of the database is older than the journal, run "quietly-server admin journal forget" and start again: `+
		`the server then applies all entries that the file has and goes on from there`, ErrLost, what, path)
}

// Open opens the journal in the file path and applies what the database does
// not have yet: a few entries after a crash, and everything since the backup
// after an older database was restored.
func Open(ctx context.Context, store *db.Store, path string, apply Apply) (*Journal, error) {
	var at Position
	raw, err := store.JournalPosition(ctx)
	known := err == nil
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}
	if known {
		if err := json.Unmarshal(raw, &at); err != nil {
			return nil, fmt.Errorf("stored position in the journal: %w", err)
		}
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil, lost(path, "the file is missing")
		}
	}
	f, created, err := openFile(path)
	if err != nil {
		return nil, err
	}
	j := &Journal{store: store, file: f}
	if err := j.start(ctx, at, known, created, apply); err != nil {
		f.close()
		return nil, err
	}
	return j, nil
}

func (j *Journal) start(ctx context.Context, at Position, known, created bool, apply Apply) error {
	f := j.file
	if known {
		switch ok, err := f.has(at); {
		case err != nil:
			return err
		case !ok && at.ID == f.first.ID && at.N < f.first.N:
			return lost(f.path, "the file does not reach back to the time of the backup")
		case !ok:
			return lost(f.path, "the file is another journal or an older copy")
		}
	} else {
		at = f.first
		if f.first.N > 0 {
			slog.Warn("the journal does not reach back to its start, so some changes of accounts may be missing")
		}
	}
	if at != f.last {
		if err := j.replay(ctx, at, apply); err != nil {
			return err
		}
	}
	if at != f.last || created || !known {
		pos, err := json.Marshal(f.last)
		if err != nil {
			return err
		}
		if err := j.store.SetJournalPosition(ctx, pos); err != nil {
			return err
		}
	}
	// What was committed just before the server stopped.
	return j.Flush(ctx)
}

func (j *Journal) replay(ctx context.Context, after Position, apply Apply) error {
	slog.Info("applying the journal to the database", "entries", j.file.last.N-after.N)
	applied, known, refused := 0, 0, 0
	if _, _, _, err := j.file.scan(func(l *line, _ []byte) error {
		if l.N <= after.N {
			return nil
		}
		var e Entry
		if err := json.Unmarshal(l.Entry, &e); err != nil {
			return fmt.Errorf("%w: entry %d", ErrDamaged, l.N)
		}
		switch ok, err := apply(ctx, &e); {
		case errors.Is(err, ErrRefused):
			refused++
			slog.Warn("an entry of the journal was refused", "entry", l.N, "type", e.Type, "error", err)
		case err != nil:
			return fmt.Errorf("apply entry %d of the journal: %w", l.N, err)
		case ok:
			applied++
		default:
			known++
		}
		return nil
	}); err != nil {
		return err
	}
	slog.Info("applied the journal", "applied", applied, "known", known, "refused", refused)
	return nil
}

// Flush returns when every change that was committed before is in the file and
// on disk. Until then nobody may be told that a change was accepted.
func (j *Journal) Flush(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancel()
	j.mu.Lock()
	defer j.mu.Unlock()
	waiting, err := j.store.JournalOutbox(ctx)
	if err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	if len(waiting) == 0 {
		return nil // somebody else has written it
	}
	ids, entries := make([]int64, len(waiting)), make([][]byte, len(waiting))
	for i, w := range waiting {
		ids[i], entries[i] = w.ID, w.Entry
	}
	if err := j.file.append(entries); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	pos, err := json.Marshal(j.file.last)
	if err != nil {
		return err
	}
	// If this fails, the entries are written once more, and applying one twice
	// does nothing.
	if err := j.store.JournalWritten(ctx, ids, pos); err != nil {
		return fmt.Errorf("journal: %w", err)
	}
	return nil
}

// Prune drops entries that are older than keep.
func (j *Journal) Prune(now time.Time, keep time.Duration) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.file.prune(now.Add(-keep).UnixMilli())
}

// Close closes the file.
func (j *Journal) Close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.file.close()
	j.file.broken = errors.New("the journal is closed")
}
