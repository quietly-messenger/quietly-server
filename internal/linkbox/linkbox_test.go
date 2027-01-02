package linkbox

import (
	"bytes"
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/wire"
)

func yes() bool { return true }

func TestMailboxLimits(t *testing.T) {
	now := time.Now()
	s := New()
	s.now = func() time.Time { return now }
	id := make([]byte, IDSize)
	put := func(field string, size int, want wire.Code) {
		t.Helper()
		if got := wire.CodeOf(s.Put(id, field, bytes.Repeat([]byte{1}, size), yes)); got != want {
			t.Errorf("%s of %d bytes: %q, want %q", field, size, got, want)
		}
	}
	put("offer", 0, wire.CodeInvalidPayload)
	put("offer", maxOpening+1, wire.CodePayloadTooLarge)
	put("offer", maxOpening, "")
	put("hello", 1, "")
	put("reveal", 1, "")
	put("grant", MaxBytes-maxOpening-1, wire.CodePayloadTooLarge)
	put("grant", MaxBytes-maxOpening-2, "")
	if s.total != MaxBytes {
		t.Errorf("%d bytes counted", s.total)
	}
	now = now.Add(TTL - time.Millisecond)
	if _, err := s.Get(id, "grant"); err != nil {
		t.Error(err)
	}
	now = now.Add(time.Millisecond)
	if _, err := s.Get(id, "grant"); wire.CodeOf(err) != wire.CodeNotFound {
		t.Errorf("after five minutes: %v", err)
	}
	if s.total != 0 || len(s.boxes) != 0 {
		t.Errorf("%d bytes in %d mailboxes left", s.total, len(s.boxes))
	}
	// A refused offer leaves nothing.
	if err := s.Put(id, "offer", []byte{1}, func() bool { return false }); wire.CodeOf(err) != wire.CodeRateLimited || len(s.boxes) != 0 {
		t.Errorf("got %v, %d mailboxes", err, len(s.boxes))
	}
}
