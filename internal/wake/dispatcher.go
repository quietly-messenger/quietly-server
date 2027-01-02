package wake

import (
	"context"
	"sync"
)

const (
	// perHost is how many requests to one push provider run at a time, and
	// atOnce how many altogether. A provider that answers slowly holds up only
	// its own pushes.
	perHost = 4
	atOnce  = 64
	// maxWaiting bounds the devices that wait for their turn. Above it a push is
	// dropped, and the next reminder replaces it.
	maxWaiting = 50_000
)

// dispatcher sends pushes, fairly between providers. Of each key only the last
// job that has not started is kept: two wakes in a row say no more than one.
type dispatcher struct {
	mu      sync.Mutex
	hosts   map[string]*host
	ready   []*host // hosts that wait for a free place, in order
	waiting int
	running int
	ctx     context.Context // nil before run and after its end
	jobs    sync.WaitGroup
}

type host struct {
	name    string
	running int
	queue   []string // keys
	jobs    map[string]func(context.Context)
	ready   bool // in dispatcher.ready
}

func newDispatcher() *dispatcher { return &dispatcher{hosts: map[string]*host{}} }

// run lets jobs start until ctx ends, and waits for those that did.
func (d *dispatcher) run(ctx context.Context) {
	d.mu.Lock()
	d.ctx = ctx
	d.start()
	d.mu.Unlock()
	<-ctx.Done()
	d.mu.Lock()
	d.ctx = nil
	d.mu.Unlock()
	d.jobs.Wait()
}

// submit queues a job. It does not block.
func (d *dispatcher) submit(name, key string, job func(context.Context)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	h := d.hosts[name]
	if h == nil {
		h = &host{name: name, jobs: map[string]func(context.Context){}}
		d.hosts[name] = h
	}
	if _, ok := h.jobs[key]; !ok {
		if d.waiting >= maxWaiting {
			d.forget(h)
			return
		}
		d.waiting++
		h.queue = append(h.queue, key)
	}
	h.jobs[key] = job
	d.offer(h)
	d.start()
}

// offer puts a host in line if it has something to send and may send it.
func (d *dispatcher) offer(h *host) {
	if !h.ready && len(h.queue) > 0 && h.running < perHost {
		h.ready = true
		d.ready = append(d.ready, h)
	}
}

func (d *dispatcher) forget(h *host) {
	if h.running == 0 && len(h.queue) == 0 {
		delete(d.hosts, h.name)
	}
}

// start runs jobs while there is room, one per host in turn.
func (d *dispatcher) start() {
	for d.ctx != nil && d.running < atOnce && len(d.ready) > 0 {
		h := d.ready[0]
		d.ready = d.ready[1:]
		h.ready = false
		key := h.queue[0]
		h.queue = h.queue[1:]
		job := h.jobs[key]
		delete(h.jobs, key)
		d.waiting--
		d.running++
		h.running++
		d.offer(h)
		ctx := d.ctx
		d.jobs.Go(func() {
			job(ctx)
			d.mu.Lock()
			defer d.mu.Unlock()
			d.running--
			h.running--
			d.offer(h)
			d.forget(h)
			d.start()
		})
	}
}
