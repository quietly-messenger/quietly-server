// Package linkbox is the mailbox through which a new device and the primary
// device of an account talk while the one is linked to the other
// (api/v2/PROTOCOL.md §12.1). The server understands none of it.
//
// It lives in memory: a mailbox is worthless after five minutes, and nothing
// about who linked a device should outlive it.
package linkbox

import (
	"crypto/sha256"
	"crypto/subtle"
	"slices"
	"sync"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/wire"
)

const (
	// IDSize is the size of a link id.
	IDSize = 16
	// TTL is link_ttl_min, counted from the offer.
	TTL = 5 * time.Minute
	// MaxBytes is link_max_bytes: everything in one mailbox.
	MaxBytes = 256 << 10

	// maxOpening bounds the three fields before the grant. They hold keys and a
	// name, and they come before anybody confirmed anything.
	maxOpening = 16 << 10
	// maxTotal bounds all mailboxes together.
	maxTotal = 64 << 20
	maxBoxes = 10_000
)

// fields in the order in which they are written, each of them once.
var fields = []string{"offer", "hello", "reveal", "grant"}

type box struct {
	data  [][]byte // as many as were written
	size  int
	until time.Time
}

// Store holds the open mailboxes.
type Store struct {
	mu    sync.Mutex
	boxes map[[sha256.Size]byte]*box
	total int
	now   func() time.Time
}

// New returns an empty Store.
func New() *Store { return &Store{boxes: map[[sha256.Size]byte]*box{}, now: time.Now} }

func notFound() error { return wire.Errorf(wire.CodeNotFound, "nothing there") }

// find returns the mailbox of an id, which is looked up by its hash.
func (s *Store) find(id []byte) (key [sha256.Size]byte, b *box) {
	key = sha256.Sum256(id)
	return key, s.boxes[key]
}

func (s *Store) remove(key [sha256.Size]byte) {
	if b := s.boxes[key]; b != nil {
		s.total -= b.size
		delete(s.boxes, key)
	}
}

// expire removes old mailboxes. There are few, because their number is limited
// by size and by address.
func (s *Store) expire() {
	now := s.now()
	for k, b := range s.boxes {
		if !now.Before(b.until) {
			s.remove(k)
		}
	}
}

// Put writes a field. The offer opens the mailbox, for which admit is asked
// first. Writing the same bytes again succeeds.
func (s *Store) Put(id []byte, field string, data []byte, admit func() bool) error {
	n := slices.Index(fields, field)
	if n < 0 || len(id) != IDSize {
		return notFound()
	}
	if len(data) == 0 {
		return wire.Errorf(wire.CodeInvalidPayload, "the field is empty")
	}
	if field != "grant" && len(data) > maxOpening || len(data) > MaxBytes {
		return wire.Errorf(wire.CodePayloadTooLarge, "the field is too large")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	key, b := s.find(id)
	switch {
	case b == nil && n > 0:
		return notFound()
	case b != nil && n < len(b.data):
		if subtle.ConstantTimeCompare(b.data[n], data) == 1 {
			return nil // a repeat after a lost response
		}
		return wire.Errorf(wire.CodeConflict, "%s was written already", field)
	case b != nil && n > len(b.data):
		return wire.Errorf(wire.CodeConflict, "%s comes first", fields[len(b.data)])
	case b != nil && b.size+len(data) > MaxBytes:
		return wire.Errorf(wire.CodePayloadTooLarge, "the mailbox is full")
	}
	if s.total+len(data) > maxTotal || b == nil && len(s.boxes) >= maxBoxes {
		return wire.RateLimited(TTL, "too many devices are being linked")
	}
	if b == nil {
		if !admit() {
			return wire.RateLimited(TTL, "too many devices are being linked from this address")
		}
		b = &box{until: s.now().Add(TTL)}
		s.boxes[key] = b
		time.AfterFunc(TTL+time.Second, func() {
			s.mu.Lock()
			defer s.mu.Unlock()
			s.expire()
		})
	}
	b.data = append(b.data, slices.Clone(data))
	b.size += len(data)
	s.total += len(data)
	return nil
}

// Get reads a field. What is not there yet, not any more or never was looks
// the same.
func (s *Store) Get(id []byte, field string) ([]byte, error) {
	n := slices.Index(fields, field)
	if n < 0 || len(id) != IDSize {
		return nil, notFound()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	_, b := s.find(id)
	if b == nil || n >= len(b.data) {
		return nil, notFound()
	}
	return b.data[n], nil
}

// Delete closes a mailbox.
func (s *Store) Delete(id []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key, _ := s.find(id)
	s.remove(key)
}
