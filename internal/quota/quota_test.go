package quota

import (
	"testing"
	"time"
)

func TestTakeIsAllOrNothing(t *testing.T) {
	c := NewCounter(time.Minute)
	now := time.Unix(1_000_000, 0)
	account := Charge{"account", 10}
	for i := 0; i < 3; i++ {
		if !c.Take(now, 1, account, Charge{"addr1", 3}) {
			t.Fatalf("take %d refused", i)
		}
	}
	if c.Take(now, 1, account, Charge{"addr1", 3}) {
		t.Fatal("one address got more than its share")
	}
	// The refused attempt must not have been charged to the account.
	if !c.Take(now, 7, account, Charge{"addr2", 7}) {
		t.Fatal("the account was charged for a refused attempt")
	}
	if c.Take(now, 1, account, Charge{"addr3", 3}) {
		t.Fatal("the account exceeded its limit")
	}
}

func TestNoDoubleAllowanceAtTheBoundary(t *testing.T) {
	c := NewCounter(time.Minute)
	start := time.Unix(1_000_000, 0)
	if !c.Take(start, 10, Charge{"k", 10}) {
		t.Fatal("first take refused")
	}
	// A second into the next window nearly everything still counts.
	if c.Take(start.Add(61*time.Second), 5, Charge{"k", 10}) {
		t.Fatal("the allowance was renewed at the boundary")
	}
	if !c.Take(start.Add(95*time.Second), 5, Charge{"k", 10}) {
		t.Fatal("half a period later half of the allowance should be back")
	}
	if !c.Take(start.Add(5*time.Minute), 10, Charge{"k", 10}) {
		t.Fatal("after a pause everything should be back")
	}
	if len(c.prev) != 0 || len(c.cur) != 1 {
		t.Fatalf("old keys are kept: %d, %d", len(c.prev), len(c.cur))
	}
}

func TestAddressKeysChangeDaily(t *testing.T) {
	var a Addresses
	now := time.Unix(1_000_000, 0)
	k := a.Key(now, "alice", "192.0.2.1")
	if k != a.Key(now.Add(time.Hour), "alice", "192.0.2.1") {
		t.Fatal("key changed within a day")
	}
	if k == a.Key(now, "bob", "192.0.2.1") || k == a.Key(now, "alice", "192.0.2.2") {
		t.Fatal("scope or address is ignored")
	}
	if k == a.Key(now.Add(24*time.Hour), "alice", "192.0.2.1") {
		t.Fatal("key survived the day")
	}
}
