package quota

import (
	"testing"
	"time"
)

func TestTakeIsAllOrNothing(t *testing.T) {
	c := NewCounter(time.Minute)
	now := time.Unix(1_000_000, 0)
	account := Charge{Key: "account", Limit: 10}
	for i := 0; i < 3; i++ {
		if !c.Take(now, 1, account, Charge{Key: "addr1", Limit: 3}) {
			t.Fatalf("take %d refused", i)
		}
	}
	if c.Take(now, 1, account, Charge{Key: "addr1", Limit: 3}) {
		t.Fatal("one address got more than its share")
	}
	// The refused attempt must not have been charged to the account.
	if !c.Take(now, 7, account, Charge{Key: "addr2", Limit: 7}) {
		t.Fatal("the account was charged for a refused attempt")
	}
	if c.Take(now, 1, account, Charge{Key: "addr3", Limit: 3}) {
		t.Fatal("the account exceeded its limit")
	}
}

func TestNoDoubleAllowanceAtTheBoundary(t *testing.T) {
	c := NewCounter(time.Minute)
	start := time.Unix(1_000_000, 0)
	if !c.Take(start, 10, Charge{Key: "k", Limit: 10}) {
		t.Fatal("first take refused")
	}
	// A second into the next window nearly everything still counts.
	if c.Take(start.Add(61*time.Second), 5, Charge{Key: "k", Limit: 10}) {
		t.Fatal("the allowance was renewed at the boundary")
	}
	if !c.Take(start.Add(95*time.Second), 5, Charge{Key: "k", Limit: 10}) {
		t.Fatal("half a period later half of the allowance should be back")
	}
	if !c.Take(start.Add(5*time.Minute), 10, Charge{Key: "k", Limit: 10}) {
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

// The key of an address changes at midnight UTC. That does not renew its share.
func TestShareAcrossMidnight(t *testing.T) {
	var a Addresses
	c := NewCounter(24 * time.Hour)
	before, after := time.Date(2027, 1, 1, 23, 59, 0, 0, time.UTC), time.Date(2027, 1, 2, 0, 1, 0, 0, time.UTC)
	if !c.Take(before, 250, a.Charge(before, "bob", "198.51.100.1", 250)) {
		t.Fatal("refused")
	}
	if c.Take(after, 50, a.Charge(after, "bob", "198.51.100.1", 250)) {
		t.Error("a fresh share after midnight")
	}
	if !c.Take(after, 250, a.Charge(after, "bob", "198.51.100.2", 250)) {
		t.Error("another address is affected")
	}
}

func TestReturn(t *testing.T) {
	c := NewCounter(time.Minute)
	now := time.Unix(1_000_000, 0)
	k := Charge{Key: "k", Limit: 10}
	c.Take(now, 10, k)
	c.Return(now, now, 4, k)
	if !c.Take(now, 4, k) || c.Take(now, 1, k) {
		t.Error("wrong amount given back")
	}
	// Into the window that it was taken from.
	later := now.Add(61 * time.Second)
	c.Take(later, 1, k)
	c.Return(later, now, 10, k)
	if c.cur["k"] != 1 || c.prev["k"] != 0 {
		t.Errorf("left: %v before that %v", c.cur, c.prev)
	}
}

// A request that read its clock before midnight and is counted after it does
// not bring the last day back, which would make new keys for everybody.
func TestLateRequestAtMidnight(t *testing.T) {
	var a Addresses
	before, after := time.Date(2027, 1, 1, 23, 59, 59, 0, time.UTC), time.Date(2027, 1, 2, 0, 0, 1, 0, time.UTC)
	a.Key(before, "bob", "x")
	key := a.Key(after, "bob", "x")
	a.Key(before, "bob", "x")
	if a.Key(after, "bob", "x") != key {
		t.Error("the key changed again")
	}
}
