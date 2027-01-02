package blobs

import (
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"

	"github.com/quietly-messenger/quietly-crypto/attachment"
)

// files is the directory with the objects: objects/ab/<hash in hex>/<part>,
// and tmp/ for parts that are still coming in. Both are on one file system, so
// that a finished part moves in one step.
type files struct{ root string }

func openFiles(root string) (*files, error) {
	f := &files{root: root}
	// Parts that were being written when the server stopped are of no use.
	if err := os.RemoveAll(f.tmp()); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(f.tmp(), 0o700); err != nil {
		return nil, err
	}
	// All the directories between the root and an object, so that placing a part
	// has only the object's own directory to make durable.
	for i := range 256 {
		if err := os.MkdirAll(filepath.Join(f.objects(), fmt.Sprintf("%02x", i)), 0o700); err != nil {
			return nil, err
		}
	}
	return f, errors.Join(syncDir(f.objects()), syncDir(f.root))
}

func (f *files) tmp() string     { return filepath.Join(f.root, "tmp") }
func (f *files) objects() string { return filepath.Join(f.root, "objects") }

func (f *files) dir(idHash []byte) string {
	name := hex.EncodeToString(idHash)
	return filepath.Join(f.objects(), name[:2], name)
}

var errLength = errors.New("part has the wrong length")

// receive writes exactly n bytes of r to a temporary file and syncs it. got is
// how many bytes came, also if it fails.
func (f *files) receive(r io.Reader, n int64) (path string, got int64, err error) {
	t, err := os.CreateTemp(f.tmp(), "part-*")
	if err != nil {
		return "", 0, err
	}
	defer func() {
		if cerr := t.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(t.Name())
		}
	}()
	// One byte more would show that the body is too long.
	got, err = io.Copy(t, io.LimitReader(r, n+1))
	if err != nil {
		return "", got, err
	}
	if got != n {
		return "", got, errLength
	}
	return t.Name(), got, t.Sync()
}

// place moves a received part into its object. It has survived a power cut once
// place returned.
func (f *files) place(tmp string, idHash []byte, part int) error {
	dir := f.dir(idHash)
	switch err := os.Mkdir(dir, 0o700); {
	case err == nil:
		if err := syncDir(filepath.Dir(dir)); err != nil {
			return err
		}
	case !errors.Is(err, fs.ErrExist):
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, strconv.Itoa(part))); err != nil {
		return err
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir) //nolint:gosec // built from a hash
	if err != nil {
		return err
	}
	defer func() { _ = d.Close() }()
	return d.Sync()
}

func (f *files) remove(idHash []byte) error { return os.RemoveAll(f.dir(idHash)) }

// each calls fn for all object directories, in batches.
func (f *files) each(batch int, fn func(hashes [][]byte) error) error {
	var hashes [][]byte
	for i := range 256 {
		entries, err := os.ReadDir(filepath.Join(f.objects(), fmt.Sprintf("%02x", i)))
		if err != nil {
			slog.Warn("read an attachment directory", "error", err)
			continue
		}
		for _, e := range entries {
			hash, err := hex.DecodeString(e.Name())
			if err != nil || len(hash) != 32 {
				continue // not ours
			}
			if hashes = append(hashes, hash); len(hashes) == batch {
				if err := fn(hashes); err != nil {
					return err
				}
				hashes = hashes[:0]
			}
		}
	}
	return fn(hashes)
}

// reader reads the parts of an object as one file.
type reader struct {
	dir  string
	size int64
	pos  int64
	cur  *os.File
	part int64 // number of the open part
}

func (f *files) open(idHash []byte, size int64) *reader {
	return &reader{dir: f.dir(idHash), size: size, part: -1}
}

// Read implements io.Reader.
func (r *reader) Read(p []byte) (int, error) {
	if r.pos >= r.size {
		return 0, io.EOF
	}
	part, off := r.pos/attachment.PartSize, r.pos%attachment.PartSize
	if r.part != part {
		r.Close()
		c, err := os.Open(filepath.Join(r.dir, strconv.FormatInt(part, 10))) //nolint:gosec // built from a hash
		if err != nil {
			return 0, err
		}
		r.cur, r.part = c, part
	}
	n, err := r.cur.ReadAt(p[:min(int64(len(p)), partLen(r.size, part)-off)], off)
	r.pos += int64(n)
	if errors.Is(err, io.EOF) {
		if n == 0 {
			return 0, fmt.Errorf("part %d: %w", part, io.ErrUnexpectedEOF)
		}
		err = nil
	}
	return n, err
}

// Seek implements io.Seeker.
func (r *reader) Seek(offset int64, whence int) (int64, error) {
	switch whence {
	case io.SeekCurrent:
		offset += r.pos
	case io.SeekEnd:
		offset += r.size
	}
	if offset < 0 {
		return 0, fs.ErrInvalid
	}
	r.pos = offset
	return offset, nil
}

// Close closes the open part.
func (r *reader) Close() {
	if r.cur != nil {
		_ = r.cur.Close()
		r.cur, r.part = nil, -1
	}
}

// partCount is how many parts an object of size bytes has.
func partCount(size int64) int64 { return (size + attachment.PartSize - 1) / attachment.PartSize }

// partLen is the length of one part.
func partLen(size, part int64) int64 { return min(attachment.PartSize, size-part*attachment.PartSize) }
