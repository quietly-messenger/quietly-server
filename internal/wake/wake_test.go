package wake

import (
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/db"
)

// One wake, reminders after 15 minutes, 1 hour and 6 hours, then silence.
func TestReminders(t *testing.T) {
	start := time.Now()
	w := &db.WakeState{Next: &start, ContactWaiting: true}
	now := start.Add(-Grace)
	if !advance(w, now, true) {
		t.Fatal("no wake for the first message")
	}
	var at []time.Duration
	for w.Next != nil {
		// More messages add nothing.
		if advance(w, w.Next.Add(-time.Second), true) {
			t.Fatal("woken for a message while others wait")
		}
		next := *w.Next
		if !advance(w, next, false) {
			t.Fatal("no reminder")
		}
		at = append(at, next.Sub(now))
	}
	if len(at) != 3 || at[0] != 15*time.Minute || at[1] != time.Hour || at[2] != 6*time.Hour {
		t.Errorf("reminders after %v", at)
	}
	if advance(w, now.Add(100*time.Hour), true) {
		t.Error("woken after the last reminder")
	}
}

func TestNothingWaits(t *testing.T) {
	now := time.Now()
	w := &db.WakeState{Count: 1, Next: &now, IntroNext: &now}
	if advance(w, now, false) || w.Next != nil || w.IntroNext != nil || w.IntroLast != nil || w.Pending {
		t.Errorf("state %+v", w)
	}
}
