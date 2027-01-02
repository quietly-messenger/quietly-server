package reqauth

import (
	"sync"
	"time"
)

const (
	// noncesPerDevice bounds what one device can occupy, so that a device
	// which floods the server locks out only itself.
	noncesPerDevice = 4096
	// noncesTotal bounds the whole cache. Above it requests are refused:
	// forgetting a nonce early would let a recorded request be replayed.
	noncesTotal = 1 << 20
)

// nonceCache remembers the nonces of verified requests for at least ttl. Only
// requests that verified under the stored key of a device get in, so nobody can
// fill it without a device of their own (v1 §5.3, audit M1).
type nonceCache struct {
	mu    sync.Mutex
	ttl   time.Duration
	start time.Time
	cur   map[string]map[string]struct{}
	prev  map[string]map[string]struct{}
	n     int // entries in cur
}

func newNonceCache(ttl time.Duration) *nonceCache {
	return &nonceCache{ttl: ttl, cur: map[string]map[string]struct{}{}}
}

type nonceResult int

const (
	nonceFresh nonceResult = iota
	nonceReplayed
	nonceFull
)

func (c *nonceCache) add(now time.Time, device, nonce string) nonceResult {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := now.Sub(c.start); d >= 2*c.ttl {
		c.cur, c.prev, c.start, c.n = map[string]map[string]struct{}{}, nil, now, 0
	} else if d >= c.ttl {
		c.cur, c.prev, c.start, c.n = map[string]map[string]struct{}{}, c.cur, now, 0
	}
	if _, ok := c.cur[device][nonce]; ok {
		return nonceReplayed
	}
	if _, ok := c.prev[device][nonce]; ok {
		return nonceReplayed
	}
	set := c.cur[device]
	if len(set) >= noncesPerDevice || c.n >= noncesTotal {
		return nonceFull
	}
	if set == nil {
		set = map[string]struct{}{}
		c.cur[device] = set
	}
	set[nonce] = struct{}{}
	c.n++
	return nonceFresh
}
