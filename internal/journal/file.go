package journal

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"syscall"
)

// Position is a place in a journal: after entry N. Sum is the hash over all
// entries up to there, so that a position fits only the journal it came from.
type Position struct {
	ID  string `json:"id"`
	N   int64  `json:"n"`
	Sum string `json:"sum"`
}

// header is the first line of the file: the position before its first entry,
// which is not 0 once old entries were dropped.
type header struct {
	Version int `json:"quietly_journal"`
	Position
}

type line struct {
	N     int64           `json:"n"`
	Sum   string          `json:"sum"`
	Entry json.RawMessage `json:"entry"`
}

// at is when the entry was made.
func (l *line) at() int64 {
	var e struct {
		At int64 `json:"at"`
	}
	_ = json.Unmarshal(l.Entry, &e) // it is JSON, and 0 is a good answer
	return e.At
}

// ErrDamaged means that the file is not a journal or was changed.
var ErrDamaged = errors.New("the journal is damaged")

func chain(sum string, entry []byte) string {
	h := sha256.New()
	_, _ = io.WriteString(h, sum)
	h.Write(entry)
	return hex.EncodeToString(h.Sum(nil))
}

// file is an open journal. Its lines are JSON, one entry each, and every line
// has the hash over all before it.
type file struct {
	path  string
	lock  *os.File
	f     *os.File
	size  int64
	first Position // before the first entry
	last  Position // after the last one
	// oldest is when the first entry was made, or 0 if there is none.
	oldest int64
	// renamed is set while the directory is not synced after prune put a new
	// file in place. Until then a crash could bring the old one back.
	renamed bool
	syncDir func(string) error // replaced in tests
	// broken is set if a failed write could not be undone.
	broken error
}

// openFile opens the journal and checks all of it. If the last line is
// incomplete, the server stopped while it wrote, and the line is removed: its
// entry still waits in the database. created is true if there was no file.
func openFile(path string) (j *file, created bool, err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, false, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_RDWR, 0o600) //nolint:gosec // the operator's path
	if err != nil {
		return nil, false, err
	}
	defer func() {
		if err != nil {
			_ = lock.Close()
		}
	}()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return nil, false, fmt.Errorf("another process uses the journal: %w", err)
	}
	// What a crash left of prune.
	if err := os.Remove(path + newSuffix); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		id := make([]byte, 16)
		_, _ = rand.Read(id) // never fails (crypto/rand)
		f, err := writeFile(path, Position{ID: hex.EncodeToString(id)}, nil)
		if err != nil {
			return nil, false, err
		}
		_ = f.Close()
		created = true
	} else if err != nil {
		return nil, false, err
	}
	if err := syncDir(filepath.Dir(path)); err != nil {
		return nil, false, err
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0o600) //nolint:gosec // the operator's path
	if err != nil {
		return nil, false, err
	}
	j = &file{path: path, lock: lock, f: f, syncDir: syncDir}
	if err := j.load(); err != nil {
		_ = f.Close()
		return nil, false, err
	}
	return j, created, nil
}

const newSuffix = ".new"

// writeFile puts a journal with a header and the given lines in the place of
// what is there, or changes nothing. It returns the new file, open. The caller
// syncs the directory.
func writeFile(path string, start Position, lines func(io.Writer) error) (f *os.File, err error) {
	tmp, err := os.OpenFile(path+newSuffix, os.O_CREATE|os.O_TRUNC|os.O_RDWR, 0o600) //nolint:gosec // the operator's path
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()
	w := bufio.NewWriter(tmp)
	h, err := json.Marshal(header{Version: 1, Position: start})
	if err != nil {
		return nil, err
	}
	_, _ = w.Write(append(h, '\n')) // an error comes back with Flush
	if lines != nil {
		if err := lines(w); err != nil {
			return nil, err
		}
	}
	if err := w.Flush(); err != nil {
		return nil, err
	}
	if err := tmp.Sync(); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return nil, err
	}
	return tmp, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // the operator's path
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

func (j *file) close() {
	_ = j.f.Close()
	_ = j.lock.Close()
}

// scan reads the file from its start and calls fn with every entry.
func (j *file) scan(fn func(l *line, raw []byte) error) (start, end Position, size int64, err error) {
	if _, err := j.f.Seek(0, io.SeekStart); err != nil {
		return start, end, 0, err
	}
	r := bufio.NewReaderSize(j.f, 1<<20)
	raw, err := r.ReadBytes('\n')
	var h header
	if err != nil || json.Unmarshal(raw, &h) != nil || h.Version != 1 || h.ID == "" {
		return start, end, 0, fmt.Errorf("%w: %s has no valid first line (docs/OPERATING.md says what to do)", ErrDamaged, j.path)
	}
	start, end, size = h.Position, h.Position, int64(len(raw))
	for {
		raw, err := r.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			return start, end, size, nil // with raw, the line is incomplete
		}
		if err != nil {
			return start, end, size, err
		}
		var l line
		if json.Unmarshal(raw, &l) != nil || l.N != end.N+1 || l.Sum != chain(end.Sum, l.Entry) {
			return start, end, size, fmt.Errorf("%w: %s, line %d (docs/OPERATING.md says what to do)", ErrDamaged, j.path, end.N-start.N+2)
		}
		if fn != nil {
			if err := fn(&l, raw); err != nil {
				return start, end, size, err
			}
		}
		end.N, end.Sum = l.N, l.Sum
		size += int64(len(raw))
	}
}

func (j *file) load() error {
	j.oldest = 0
	first, last, size, err := j.scan(func(l *line, _ []byte) error {
		if j.oldest == 0 {
			j.oldest = l.at()
		}
		return nil
	})
	if err != nil {
		return err
	}
	st, err := j.f.Stat()
	if err != nil {
		return err
	}
	if st.Size() != size {
		slog.Warn("remove an incomplete entry at the end of the journal")
		if err := j.f.Truncate(size); err != nil {
			return err
		}
		if err := j.f.Sync(); err != nil {
			return err
		}
	}
	j.first, j.last, j.size = first, last, size
	return nil
}

// has reports whether p is a position in this journal.
func (j *file) has(p Position) (bool, error) {
	found := p == j.first
	_, _, _, err := j.scan(func(l *line, _ []byte) error {
		found = found || p == Position{ID: j.first.ID, N: l.N, Sum: l.Sum}
		return nil
	})
	return found, err
}

// ready returns an error if nothing may be written now.
func (j *file) ready() error {
	if j.broken != nil || !j.renamed {
		return j.broken
	}
	if err := j.syncDir(filepath.Dir(j.path)); err != nil {
		return err
	}
	j.renamed = false
	return nil
}

// append writes entries and returns when they are on disk. If that fails,
// nothing of them is in the file.
func (j *file) append(entries [][]byte) error {
	if err := j.ready(); err != nil || len(entries) == 0 {
		return err
	}
	var out bytes.Buffer
	last := j.last
	for _, e := range entries {
		last.N, last.Sum = last.N+1, chain(last.Sum, e)
		b, err := json.Marshal(line{N: last.N, Sum: last.Sum, Entry: e})
		if err != nil {
			return err
		}
		out.Write(b)
		out.WriteByte('\n')
	}
	_, err := j.f.WriteAt(out.Bytes(), j.size)
	if err == nil {
		err = j.f.Sync()
	}
	if err != nil {
		if terr := j.f.Truncate(j.size); terr != nil {
			j.broken = fmt.Errorf("the journal is in an unknown state, restart the server: %w", terr)
		}
		return err
	}
	j.last, j.size = last, j.size+int64(out.Len())
	if j.oldest == 0 {
		j.oldest = (&line{Entry: entries[0]}).at()
	}
	return nil
}

// pruneStep is how much too old the first entry has to be before the file is
// written anew, in milliseconds. Requests wait for that.
const pruneStep = 24 * 60 * 60 * 1000

// prune drops the entries from the start of the file that are older than
// before, which is in Unix milliseconds.
func (j *file) prune(before int64) error {
	if err := j.ready(); err != nil {
		return err
	}
	if j.oldest == 0 || j.oldest+pruneStep > before {
		return nil
	}
	keep := j.first
	old := true
	if _, _, _, err := j.scan(func(l *line, _ []byte) error {
		if old = old && l.at() < before; old {
			keep.N, keep.Sum = l.N, l.Sum
		}
		return nil
	}); err != nil {
		return err
	}
	f, err := writeFile(j.path, keep, func(w io.Writer) error {
		_, _, _, err := j.scan(func(l *line, raw []byte) error {
			if l.N <= keep.N {
				return nil
			}
			_, err := w.Write(raw)
			return err
		})
		return err
	})
	if err != nil {
		return err
	}
	_ = j.f.Close()
	j.f, j.renamed = f, true
	if err := j.load(); err != nil {
		j.broken = err
		return err
	}
	return j.ready()
}
