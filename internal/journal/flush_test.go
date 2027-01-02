package journal

import (
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/db"
)

// If the run of Flush panics (net/http goes on after a panic in a request),
// those who share it are not told that everything is on disk.
func TestFlushThatPanics(t *testing.T) {
	t.Parallel()
	j := &Journal{store: db.New(nil), unmarked: map[int64]bool{}} // a nil pool panics
	j.mu.Lock()
	go func() {
		defer func() { _ = recover() }()
		_ = j.Flush(t.Context())
	}()
	time.Sleep(50 * time.Millisecond)
	got := make(chan error, 1)
	go func() { got <- j.Flush(t.Context()) }()
	time.Sleep(50 * time.Millisecond)
	j.mu.Unlock()
	if err := <-got; err == nil {
		t.Error("success, and nothing was written")
	}
}
