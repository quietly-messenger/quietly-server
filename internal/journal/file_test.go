package journal

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func entryAt(at int64) []byte { return fmt.Appendf(nil, `{"type":"list","at":%d}`, at) }

func open(t *testing.T, path string) *file {
	t.Helper()
	f, _, err := openFile(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.close)
	return f
}

func times(t *testing.T, f *file) (out []int64) {
	t.Helper()
	if _, _, _, err := f.scan(func(l *line, _ []byte) error { out = append(out, l.at()); return nil }); err != nil {
		t.Fatal(err)
	}
	return out
}

func written(t *testing.T, ats ...int64) (path string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "new", "journal")
	f := open(t, path)
	for _, at := range ats {
		if err := f.append([][]byte{entryAt(at)}); err != nil {
			t.Fatal(err)
		}
	}
	f.close()
	return path
}

func TestIncompleteLastEntry(t *testing.T) {
	t.Parallel()
	path := written(t, 1, 2, 3)
	whole, err := os.ReadFile(path) //nolint:gosec // a temporary file
	if err != nil {
		t.Fatal(err)
	}
	for _, cut := range []int{1, 10, 100} {
		if err := os.WriteFile(path, whole[:len(whole)-cut], 0o600); err != nil {
			t.Fatal(err)
		}
		f := open(t, path)
		if f.last.N != 2 || len(times(t, f)) != 2 {
			t.Fatalf("%d bytes missing: at %d", cut, f.last.N)
		}
		if err := f.append([][]byte{entryAt(3)}); err != nil {
			t.Fatal(err)
		}
		f.close()
		if got, _ := os.ReadFile(path); !bytes.Equal(got, whole) {
			t.Fatalf("%d bytes missing: the file differs after writing the entry again", cut)
		}
	}
}

func TestDamagedJournalIsRefused(t *testing.T) {
	t.Parallel()
	path := written(t, 1, 2, 3)
	whole, _ := os.ReadFile(path)
	lines := bytes.SplitAfter(whole, []byte("\n"))
	for name, data := range map[string][]byte{
		"empty":         {},
		"no header":     bytes.Join(lines[1:], nil),
		"changed entry": bytes.Replace(whole, []byte(`"at":2`), []byte(`"at":9`), 1),
		"missing entry": bytes.Join([][]byte{lines[0], lines[1], lines[3]}, nil),
		"two in a line": bytes.Replace(whole, []byte("}\n"), []byte("} "), 2),
	} {
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		if name == "missing entry" || name == "changed entry" {
			// The guide says to keep the lines before this one.
			const want = "line 3 "
			if _, _, err := openFile(path); err == nil || !strings.Contains(err.Error(), want) {
				t.Errorf("%s: %v does not name %s", name, err, want)
			}
		}
		if f, _, err := openFile(path); !errors.Is(err, ErrDamaged) {
			t.Errorf("%s: %v", name, err)
			if err == nil {
				f.close()
			}
		}
		if got, _ := os.ReadFile(path); !bytes.Equal(got, data) {
			t.Errorf("%s: the file was changed", name)
		}
	}
}

func TestOneProcessPerJournal(t *testing.T) {
	t.Parallel()
	path := written(t, 1)
	f := open(t, path)
	if _, _, err := openFile(path); err == nil {
		t.Fatal("opened twice")
	}
	f.close()
	open(t, path)
}

func TestPrune(t *testing.T) {
	t.Parallel()
	const day = pruneStep
	path := written(t, day, 2*day, 2*day+1, 4*day, 3*day, 5*day)
	f := open(t, path)
	before := f.last
	if err := f.prune(2*day - 1); err != nil || len(times(t, f)) != 6 {
		t.Fatalf("written anew for one entry that is hardly too old: %v", err)
	}
	// Entries stay in a row: one that is old stays behind one that is not.
	if err := f.prune(3*day + 1); err != nil {
		t.Fatal(err)
	}
	if got := times(t, f); len(got) != 3 || got[0] != 4*day {
		t.Fatalf("left: %v", got)
	}
	if f.last != before || f.first.N != 3 || f.first.ID != before.ID {
		t.Fatalf("from %+v to %+v", f.first, f.last)
	}
	if ok, err := f.has(before); err != nil || !ok {
		t.Fatal("the position of the database is gone", err)
	}
	if err := f.append([][]byte{entryAt(6 * day)}); err != nil {
		t.Fatal(err)
	}
	if err := f.prune(100 * day); err != nil || len(times(t, f)) != 0 {
		t.Fatal("not everything was dropped", err)
	}
	if err := f.append([][]byte{entryAt(101 * day)}); err != nil {
		t.Fatal(err)
	}
	f.close()
	f = open(t, path)
	if f.first.N != 7 || f.last.N != 8 || f.oldest != 101*day {
		t.Fatalf("after reopening: %+v to %+v, oldest %d", f.first, f.last, f.oldest)
	}
}

// The new file is there, but perhaps not yet after a crash. Nothing may be
// reported as written before the directory is synced.
func TestPruneThatCouldNotSync(t *testing.T) {
	t.Parallel()
	path := written(t, pruneStep, 9*pruneStep)
	f := open(t, path)
	if err := f.prune(8 * pruneStep); err != nil {
		t.Fatal(err)
	}
	here, err := f.f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if there, err := os.Stat(path); err != nil || !os.SameFile(here, there) {
		t.Fatal("the open file is not the one with the name")
	}
	works := f.syncDir
	f.syncDir = func(string) error { return errors.New("no") }
	if err := f.append([][]byte{entryAt(20 * pruneStep)}); err != nil {
		t.Fatal("the directory is synced already", err)
	}
	if err := f.prune(19 * pruneStep); err == nil {
		t.Fatal("no error from prune")
	}
	if err := f.append([][]byte{entryAt(21 * pruneStep)}); err == nil {
		t.Fatal("written before the directory was synced")
	}
	f.syncDir = works
	if err := f.append([][]byte{entryAt(21 * pruneStep)}); err != nil {
		t.Fatal(err)
	}
	f.close()
	if got := times(t, open(t, path)); len(got) != 2 {
		t.Fatalf("after reopening: %v", got)
	}
}

func TestFailedWriteLeavesNothing(t *testing.T) {
	t.Parallel()
	path := written(t, 1)
	f := open(t, path)
	rw := f.f
	ro, err := os.Open(path) //nolint:gosec // a temporary file
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ro.Close() })
	f.f = ro
	if err := f.append([][]byte{entryAt(2)}); err == nil {
		t.Fatal("written to a file that is open for reading")
	}
	// It could not even be truncated, so nothing more may be added.
	f.f = rw
	if err := f.append([][]byte{entryAt(2)}); err == nil {
		t.Fatal("went on with a journal in an unknown state")
	}
}
