package dispatch

import (
	"context"
	"testing"
	"time"

	fleetv1 "github.com/denny-bold/fleet-console/protocol/gen/fleetv1"
)

func collect() (Emitter, chan *fleetv1.CommandResult) {
	ch := make(chan *fleetv1.CommandResult, 16)
	return func(m *fleetv1.AgentMessage) {
		if r := m.GetResult(); r != nil {
			ch <- r
		}
	}, ch
}

func block(ctx context.Context, _ *fleetv1.Command, _ Output) *fleetv1.CommandResult {
	<-ctx.Done()
	return &fleetv1.CommandResult{}
}

func next(t *testing.T, ch chan *fleetv1.CommandResult) *fleetv1.CommandResult {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(3 * time.Second):
		t.Fatal("no result")
		return nil
	}
}

func TestTimeoutCancelBusy(t *testing.T) {
	d := New(1)
	d.Register("block", block)
	emit, ch := collect()
	ctx := context.Background()

	d.Dispatch(ctx, &fleetv1.Command{Id: "a", Kind: "block", TimeoutS: 1}, emit)
	d.Dispatch(ctx, &fleetv1.Command{Id: "b", Kind: "block"}, emit) // cap is 1
	if r := next(t, ch); r.GetId() != "b" || r.GetError() != "busy" {
		t.Fatalf("want busy for b, got %+v", r)
	}
	if r := next(t, ch); r.GetId() != "a" || r.GetError() != "timeout" {
		t.Fatalf("want timeout for a, got %+v", r)
	}

	// a's result is sent just before its slot is freed; wait for the slot.
	for i := 0; d.Running() != 0 && i < 200; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	d.Dispatch(ctx, &fleetv1.Command{Id: "c", Kind: "block"}, emit)
	time.Sleep(50 * time.Millisecond)
	d.Cancel("c")
	if r := next(t, ch); r.GetId() != "c" || r.GetError() != "cancelled" {
		t.Fatalf("want cancelled for c, got %+v", r)
	}
	for i := 0; d.Running() != 0 && i < 200; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	if d.Running() != 0 {
		t.Fatalf("running = %d", d.Running())
	}
}

func TestPanicIsContained(t *testing.T) {
	d := New(2)
	d.Register("boom", func(context.Context, *fleetv1.Command, Output) *fleetv1.CommandResult { panic("x") })
	emit, ch := collect()
	d.Dispatch(context.Background(), &fleetv1.Command{Id: "p", Kind: "boom"}, emit)
	if r := next(t, ch); r.GetError() != "handler_panic" {
		t.Fatalf("got %+v", r)
	}
}
