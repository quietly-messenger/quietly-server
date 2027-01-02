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

	mu   sync.Mutex // one writer
	file *file
	// unmarked are the ids of entries that are in the file, while the database
	// does not know that yet.
	unmarked map[int64]bool

	nextMu sync.Mutex
	next   *flush // the one that has not begun yet, or nil
}

// flush is one run of writing what waits. Everybody who came before it began
// shares its result.
type flush struct {
	done chan struct{}
	err  error
}

// stored is what the database remembers of the journal.
type stored struct {
	Position
	// Off means that the server ran without a journal.
	Off bool `json:"off,omitempty"`
}

// Without notes in the database that the server runs without a journal, so that
// a later one does not look complete.
func Without(ctx context.Context, store *db.Store) error {
	b, err := json.Marshal(stored{Off: true})
	if err != nil {
		return err
	}
	return store.SetJournalPosition(ctx, b)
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
	var at stored
	raw, err := store.JournalPosition(ctx)
	known := err == nil
	if err != nil && !errors.Is(err, db.ErrNotFound) {
		return nil, err
	}
	if known {
		if err := json.Unmarshal(raw, &at); err != nil {
			return nil, fmt.Errorf("stored position in the journal: %w", err)
		}
		known = !at.Off
		if at.Off {
			slog.Warn("the server ran without the journal, which lacks the changes of that time: " +
				"make a new backup of the database now, because after restoring an older one accounts can be lost")
		}
	}
	if known {
		if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
			return nil, lost(path, "the file is missing")
		}
	}
	f, created, err := openFile(path)
	if err != nil {
		return nil, err
	}
	j := &Journal{store: store, file: f, unmarked: map[int64]bool{}}
	if err := j.start(ctx, at.Position, known, created, apply); err != nil {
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
	j.nextMu.Lock()
	f := j.next
	if f != nil {
		j.nextMu.Unlock()
		<-f.done
		return f.err
	}
	f = &flush{done: make(chan struct{}), err: errors.New("journal: writing was interrupted")} // if it panics
	j.next = f
	j.nextMu.Unlock()

	defer close(f.done)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.nextMu.Lock()
	j.next = nil
	j.nextMu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), flushTimeout)
	defer cancel()
	if f.err = j.write(ctx); f.err != nil {
		f.err = fmt.Errorf("journal: %w", f.err)
	}
	return f.err
}

func (j *Journal) write(ctx context.Context) error {
	waiting, err := j.store.JournalOutbox(ctx)
	if err != nil || len(waiting) == 0 {
		return err
	}
	ids := make([]int64, len(waiting))
	var entries [][]byte
	for i, w := range waiting {
		ids[i] = w.ID
		if !j.unmarked[w.ID] {
			entries = append(entries, w.Entry)
		}
	}
	if err := j.file.append(entries); err != nil {
		return err
	}
	for _, id := range ids {
		j.unmarked[id] = true
	}
	pos, err := json.Marshal(j.file.last)
	if err != nil {
		return err
	}
	// If this fails and the server stops, the entries are written once more, and
	// applying one twice does nothing.
	if err := j.store.JournalWritten(ctx, ids, pos); err != nil {
		return err
	}
	clear(j.unmarked)
	return nil
}

// Settle is Flush for somebody who only asks about an account: it does nothing
// unless a change of that account waits.
func (j *Journal) Settle(ctx context.Context, userID string) error {
	if waits, err := j.store.JournalWaits(ctx, userID); err != nil || !waits {
		return err
	}
	return j.Flush(ctx)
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
