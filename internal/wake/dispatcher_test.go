package wake

import (
	"context"
	"fmt"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

const perHost, atOnce = 4, 64

func startDispatcher(t *testing.T) (d *dispatcher, stop func()) {
	d = newDispatcher(perHost, atOnce)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { d.run(ctx); close(done) }()
	return d, func() { cancel(); <-done }
}

// A host that answers slowly gets few requests at a time and holds up no other.
func TestDispatcherIsFair(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, stop := startDispatcher(t)
		var slow, most, sent atomic.Int32
		for i := range 20 {
			d.submit("slow", fmt.Sprint(i), func(context.Context) {
				most.Store(max(most.Load(), slow.Add(1)))
				time.Sleep(5 * time.Second)
				slow.Add(-1)
				sent.Add(1)
			})
		}
		start, other := time.Now(), new(atomic.Bool)
		d.submit("other", "x", func(context.Context) { other.Store(true) })
		synctest.Wait()
		if !other.Load() {
			t.Error("the other host waits")
		}
		for sent.Load() < 20 {
			time.Sleep(time.Second)
		}
		if most.Load() != perHost || time.Since(start) > 26*time.Second {
			t.Errorf("%d at once, all done after %v", most.Load(), time.Since(start))
		}
		synctest.Wait()
		stop()
		if len(d.hosts) != 0 || len(d.ready) != 0 || d.waiting != 0 || d.running != 0 {
			t.Error("something is left")
		}
	})
}

// Hosts beyond the total limit get their turn when places become free.
func TestDispatcherTotal(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, stop := startDispatcher(t)
		var running, most, sent atomic.Int32
		for h := range 50 {
			for i := range 4 {
				d.submit(fmt.Sprint(h), fmt.Sprint(i), func(context.Context) {
					most.Store(max(most.Load(), running.Add(1)))
					time.Sleep(time.Second)
					running.Add(-1)
					sent.Add(1)
				})
			}
		}
		time.Sleep(time.Minute)
		if most.Load() != atOnce || sent.Load() != 200 {
			t.Errorf("%d at once, %d sent", most.Load(), sent.Load())
		}
		stop()
	})
}

// Of each device only the last push that has not started is kept.
func TestDispatcherKeepsTheLast(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		d, stop := startDispatcher(t)
		for i := range perHost {
			d.submit("h", fmt.Sprint(i), func(context.Context) { time.Sleep(time.Second) })
		}
		var got []int
		for i := range 100 {
			d.submit("h", "device", func(context.Context) { got = append(got, i) })
		}
		time.Sleep(2 * time.Second)
		stop()
		if len(got) != 1 || got[0] != 99 {
			t.Errorf("ran %v", got)
		}
		d.submit("h", "device", func(context.Context) { t.Error("sent after the end") })
		synctest.Wait()
	})
}
