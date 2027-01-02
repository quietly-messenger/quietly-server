// Package quota counts usage per key over a sliding period, in memory. It
// serves the limits of protocol v2 §11 and §10.2, where one source address may
// use only a share of somebody's allowance.
package quota

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"sync"
	"time"
)

// Counter measures how much was used per key in the last period. It keeps two
// fixed windows and weighs the older one by how much of it still overlaps the
// period, so nobody gets a double allowance at a window boundary.
//
// Its memory is bounded by what it admits: a key exists only after usage was
// admitted for it, and it is forgotten after two periods.
type Counter struct {
	mu     sync.Mutex
	period time.Duration
	start  time.Time // of the current window
	cur    map[string]int64
	prev   map[string]int64
}

// NewCounter returns a counter over period.
func NewCounter(period time.Duration) *Counter {
	return &Counter{period: period, cur: map[string]int64{}, prev: map[string]int64{}}
}

// Charge asks for usage under one key with the limit for that key.
type Charge struct {
	Key   string
	Limit int64
	// Before is a key that the same thing had until a while ago, or "". What was
	// used under it counts as well.
	Before string
}

func (c *Counter) rotate(now time.Time) {
	if c.start.IsZero() {
		c.start = now
	}
	switch d := now.Sub(c.start); {
	case d >= 2*c.period:
		c.cur, c.prev, c.start = map[string]int64{}, map[string]int64{}, now
	case d >= c.period:
		c.cur, c.prev, c.start = map[string]int64{}, c.cur, c.start.Add(c.period)
	}
}

func (c *Counter) used(now time.Time, ch Charge) int64 {
	n := c.usedBy(now, ch.Key)
	if ch.Before != "" {
		n += c.usedBy(now, ch.Before)
	}
	return n
}

func (c *Counter) usedBy(now time.Time, key string) int64 {
	left := 1 - float64(now.Sub(c.start))/float64(c.period)
	left = min(max(left, 0), 1)
	return c.cur[key] + int64(float64(c.prev[key])*left)
}

// Take uses n under every key, or under none of them if that would exceed any
// limit.
func (c *Counter) Take(now time.Time, n int64, charges ...Charge) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rotate(now)
	for _, ch := range charges {
		if c.used(now, ch)+n > ch.Limit {
			return false
		}
	}
	for _, ch := range charges {
		c.cur[ch.Key] += n
	}
	return true
}

// Return gives back n that was taken at the time taken and not used after all.
func (c *Counter) Return(now, taken time.Time, n int64, charges ...Charge) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rotate(now)
	window := c.cur
	if taken.Before(c.start) {
		window = c.prev
	}
	for _, ch := range charges {
		if left := window[ch.Key] - n; left > 0 {
			window[ch.Key] = left
		} else {
			delete(window, ch.Key)
		}
	}
}

// Fits reports whether Take would succeed, without using anything.
func (c *Counter) Fits(now time.Time, n int64, charges ...Charge) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.rotate(now)
	for _, ch := range charges {
		if c.used(now, ch)+n > ch.Limit {
			return false
		}
	}
	return true
}

// Addresses turns source addresses into keys that mean nothing tomorrow: a
// keyed hash whose key lives in memory and changes every day (§11).
type Addresses struct {
	mu     sync.Mutex
	day    int64
	key    [32]byte
	before [32]byte // yesterday's, so that midnight does not give a fresh share
}

// Key returns the counting key of an address within a scope, for instance the
// account it writes to. The address has to be aggregated already.
func (a *Addresses) Key(now time.Time, scope, addr string) string {
	return a.Charge(now, scope, addr, 0).Key
}

// Charge is a charge for an address within a scope.
func (a *Addresses) Charge(now time.Time, scope, addr string, limit int64) Charge {
	day := now.Unix() / 86400
	a.mu.Lock()
	if day > a.day { // a request that began before midnight does not turn it back
		if day == a.day+1 {
			a.before = a.key
		} else {
			_, _ = rand.Read(a.before[:]) // never fails (crypto/rand)
		}
		a.day = day
		_, _ = rand.Read(a.key[:])
	}
	key, before := a.key, a.before
	a.mu.Unlock()
	return Charge{Key: addressKey(key[:], scope, addr), Before: addressKey(before[:], scope, addr), Limit: limit}
}

func addressKey(key []byte, scope, addr string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(scope))
	m.Write([]byte{0})
	m.Write([]byte(addr))
	return string(m.Sum(nil)[:16])
}

// Share is the part of a limit that one source address may use: a quarter, and
// at least one.
func Share(limit int64) int64 { return max(limit/4, 1) }
