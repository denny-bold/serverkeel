package metrics

import (
	"context"
	"sync"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

// Queue holds points until a session sends them. Bounded: when the gateway is
// unreachable for longer than cap*interval, the oldest points are dropped.
type Queue struct {
	mu     sync.Mutex
	points []*fleetv1.MetricPoint
	cap    int
	notify chan struct{}
}

func NewQueue(capacity int) *Queue {
	return &Queue{cap: capacity, notify: make(chan struct{}, 1)}
}

func (q *Queue) Push(p *fleetv1.MetricPoint) {
	q.mu.Lock()
	q.points = append(q.points, p)
	if over := len(q.points) - q.cap; over > 0 {
		q.points = append(q.points[:0:0], q.points[over:]...)
	}
	q.mu.Unlock()
	select {
	case q.notify <- struct{}{}:
	default:
	}
}

// Drain removes and returns up to max points (oldest first).
func (q *Queue) Drain(max int) []*fleetv1.MetricPoint {
	q.mu.Lock()
	defer q.mu.Unlock()
	n := min(max, len(q.points))
	out := q.points[:n:n]
	q.points = append(q.points[:0:0], q.points[n:]...)
	return out
}

// Requeue puts unsent points back at the front (send failed).
func (q *Queue) Requeue(ps []*fleetv1.MetricPoint) {
	q.mu.Lock()
	q.points = append(append([]*fleetv1.MetricPoint{}, ps...), q.points...)
	if over := len(q.points) - q.cap; over > 0 {
		q.points = q.points[over:]
	}
	q.mu.Unlock()
}

func (q *Queue) Len() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.points)
}

func (q *Queue) Notify() <-chan struct{} { return q.notify }

// Run samples every interval until ctx ends. interval can be changed at any
// time via SetInterval (the gateway's Welcome may override the default).
type Runner struct {
	C        *Collector
	Q        *Queue
	interval chan time.Duration
	// OnPoint, if set, sees every point (the disk-threshold watcher uses it).
	OnPoint func(*fleetv1.MetricPoint)
}

func NewRunner(c *Collector, q *Queue) *Runner {
	return &Runner{C: c, Q: q, interval: make(chan time.Duration, 1)}
}

func (r *Runner) SetInterval(d time.Duration) {
	if d <= 0 {
		return
	}
	select {
	case <-r.interval:
	default:
	}
	r.interval <- d
}

func (r *Runner) Run(ctx context.Context, every time.Duration) {
	prev := r.C.Sample(time.Now())
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case d := <-r.interval:
			if d != every {
				every = d
				t.Reset(every)
			}
		case now := <-t.C:
			cur := r.C.Sample(now)
			p := r.C.Point(prev, cur)
			prev = cur
			r.Q.Push(p)
			if r.OnPoint != nil {
				r.OnPoint(p)
			}
		}
	}
}
