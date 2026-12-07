// Package dispatch runs commands sent by the gateway. Each command kind maps
// to a Handler; handlers run concurrently (bounded), honour timeouts and can be
// cancelled by id. Output chunks and the final result go through Emit.
package dispatch

import (
	"context"
	"fmt"
	"os"
	"runtime/debug"
	"sync"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

const DefaultTimeout = 60 * time.Second

// Emitter sends agent messages back to the gateway. It must be safe for
// concurrent use and must not block forever (the agent's sender drops or
// buffers when the stream is down).
type Emitter func(*fleetv1.AgentMessage)

// Output lets a handler stream stdout/stderr chunks for its command.
type Output func(stream fleetv1.CommandOutput_Stream, data []byte)

// Handler executes one command. Return a result; Dispatcher fills id/duration.
type Handler func(ctx context.Context, cmd *fleetv1.Command, out Output) *fleetv1.CommandResult

type Dispatcher struct {
	handlers map[string]Handler
	sem      chan struct{}

	mu      sync.Mutex
	running map[string]context.CancelFunc
	wg      sync.WaitGroup
}

func New(maxConcurrent int) *Dispatcher {
	if maxConcurrent <= 0 {
		maxConcurrent = 8
	}
	return &Dispatcher{
		handlers: map[string]Handler{},
		sem:      make(chan struct{}, maxConcurrent),
		running:  map[string]context.CancelFunc{},
	}
}

// Register binds a command kind to a handler. Call before Dispatch.
func (d *Dispatcher) Register(kind string, h Handler) { d.handlers[kind] = h }

// Handler returns the handler for a kind (nil if none), for tests.
func (d *Dispatcher) Handler(kind string) Handler { return d.handlers[kind] }

// Running reports how many commands are in flight.
func (d *Dispatcher) Running() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.running)
}

// Dispatch starts cmd in the background. It never blocks the receive loop:
// if the concurrency cap is hit, the command is rejected with "busy".
func (d *Dispatcher) Dispatch(parent context.Context, cmd *fleetv1.Command, emit Emitter) {
	h, ok := d.handlers[cmd.GetKind()]
	if !ok {
		emit(result(cmd.GetId(), &fleetv1.CommandResult{Error: "unknown_kind"}, 0))
		return
	}

	d.mu.Lock()
	if _, dup := d.running[cmd.GetId()]; dup || cmd.GetId() == "" {
		d.mu.Unlock()
		emit(result(cmd.GetId(), &fleetv1.CommandResult{Error: "duplicate_or_missing_id"}, 0))
		return
	}
	select {
	case d.sem <- struct{}{}:
	default:
		d.mu.Unlock()
		emit(result(cmd.GetId(), &fleetv1.CommandResult{Error: "busy"}, 0))
		return
	}
	timeout := DefaultTimeout
	if t := cmd.GetTimeoutS(); t > 0 {
		timeout = time.Duration(t) * time.Second
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	d.running[cmd.GetId()] = cancel
	d.wg.Add(1)
	d.mu.Unlock()

	go func() {
		defer d.wg.Done()
		defer func() { <-d.sem }()
		defer func() {
			d.mu.Lock()
			delete(d.running, cmd.GetId())
			d.mu.Unlock()
			cancel()
		}()

		start := time.Now()
		out := func(stream fleetv1.CommandOutput_Stream, data []byte) {
			emit(&fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_Output{
				Output: &fleetv1.CommandOutput{Id: cmd.GetId(), Stream: stream, Data: data},
			}})
		}

		var res *fleetv1.CommandResult
		func() {
			defer func() {
				if r := recover(); r != nil {
					fmt.Fprintf(os.Stderr, "panic in command %s: %v\n%s", cmd.GetKind(), r, debug.Stack())
					res = &fleetv1.CommandResult{Error: "handler_panic", Data: map[string]string{"panic": fmt.Sprint(r)}}
				}
			}()
			res = h(ctx, cmd, out)
		}()
		if res == nil {
			res = &fleetv1.CommandResult{Error: "no_result"}
		}
		switch ctx.Err() {
		case context.DeadlineExceeded:
			res.Ok, res.Error = false, "timeout"
		case context.Canceled:
			if res.GetError() == "" && !res.GetOk() {
				res.Error = "cancelled"
			}
		}
		emit(result(cmd.GetId(), res, time.Since(start)))
	}()
}

// Cancel stops a running command by id. Unknown ids are ignored.
func (d *Dispatcher) Cancel(id string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if c, ok := d.running[id]; ok {
		c()
	}
}

// CancelAll stops every running command and waits for handlers to return.
func (d *Dispatcher) CancelAll() {
	d.mu.Lock()
	for _, c := range d.running {
		c()
	}
	d.mu.Unlock()
	d.wg.Wait()
}

func result(id string, r *fleetv1.CommandResult, dur time.Duration) *fleetv1.AgentMessage {
	r.Id = id
	r.DurationMs = dur.Milliseconds()
	return &fleetv1.AgentMessage{Body: &fleetv1.AgentMessage_Result{Result: r}}
}
