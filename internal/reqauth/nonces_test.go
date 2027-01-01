package reqauth

import (
	"strconv"
	"testing"
	"time"
)

func TestNoncesAreRememberedForTheWholeWindow(t *testing.T) {
	c := newNonceCache(2 * time.Minute)
	now := time.Unix(1_000_000, 0)
	for _, wait := range []time.Duration{0, time.Second, 119 * time.Second, 2 * time.Minute} {
		n := "n" + wait.String()
		if c.add(now, "a.1", n) != nonceFresh {
			t.Fatalf("%s: fresh nonce refused", n)
		}
		if c.add(now.Add(wait), "a.1", n) != nonceReplayed {
			t.Fatalf("replay after %s accepted", wait)
		}
		now = now.Add(time.Hour)
	}
	if c.add(now, "a.1", "x") != nonceFresh || c.add(now, "b.1", "x") != nonceFresh {
		t.Fatal("nonces of different devices collide")
	}
}

// A device that floods the server must not push out anybody's nonces, and must
// not lock out anybody but itself (audit M1).
func TestFloodHurtsOnlyItself(t *testing.T) {
	c := newNonceCache(2 * time.Minute)
	now := time.Unix(1_000_000, 0)
	c.add(now, "victim.1", "captured")
	refused := false
	for i := range 3 * noncesPerDevice {
		refused = c.add(now, "flood.1", strconv.Itoa(i)) == nonceFull || refused
	}
	if !refused {
		t.Fatal("the flood was never refused")
	}
	if c.add(now, "victim.1", "captured") != nonceReplayed {
		t.Fatal("the flood made room for a replay")
	}
	if c.add(now, "victim.1", "next") != nonceFresh {
		t.Fatal("the flood locked out somebody else")
	}
}
