package wake

import (
	"testing"
	"time"

	"github.com/quietly-messenger/quietly-server/internal/db"
)

// One wake, reminders after 15 minutes, 1 hour and 6 hours, then silence.
func TestReminders(t *testing.T) {
	start := time.Now()
	w := &db.WakeState{Next: &start, Contact: db.Waiting{Now: true}}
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

// After a part of the queue was acknowledged, messages that arrive do not start
// the next wake earlier.
func TestAfterPartOfTheQueue(t *testing.T) {
	now := time.Now()
	next := now.Add(Grace)
	w := &db.WakeState{Count: -1, Next: &next, Contact: db.Waiting{Now: true}}
	if advance(w, now, true) {
		t.Fatal("woken while the device is at work")
	}
	if !advance(w, next, false) || w.Count != 1 || !w.Next.Equal(next.Add(15*time.Minute)) {
		t.Errorf("state %+v", w)
	}
}

// A message that is held back keeps its wake.
func TestHeldMessages(t *testing.T) {
	now := time.Now()
	due, held := now, now.Add(10*time.Second)
	w := &db.WakeState{Next: &due, IntroNext: &due, Contact: db.Waiting{Held: &held}, Intro: db.Waiting{Held: &held}}
	want := held.Add(Grace)
	if advance(w, now, true) || w.Next == nil || !w.Next.Equal(want) || w.IntroNext == nil || !w.IntroNext.Equal(want) {
		t.Errorf("state %+v", w)
	}
}

// One wake for strangers per hour: a message within the hour waits for its end.
func TestPauseForStrangers(t *testing.T) {
	now := time.Now()
	last, next := now.Add(-20*time.Minute), now.Add(40*time.Minute)
	w := &db.WakeState{IntroNext: &next, IntroLast: &last, Intro: db.Waiting{Now: true}}
	if advance(w, now, true) {
		t.Fatal("woken twice within an hour")
	}
	if !advance(w, next, false) || w.IntroNext != nil || !w.IntroLast.Equal(next) {
		t.Errorf("state %+v", w)
	}
}

// If one stranger's message wakes the device while another is held back, the
// second gets its turn at the end of the hour.
func TestHeldBehindAnother(t *testing.T) {
	now := time.Now()
	held := now.Add(5 * time.Second)
	w := &db.WakeState{IntroNext: &now, Intro: db.Waiting{Now: true, Held: &held}}
	if !advance(w, now, false) || w.IntroNext == nil || !w.IntroNext.Equal(now.Add(IntroPause)) {
		t.Errorf("state %+v", w)
	}
}
