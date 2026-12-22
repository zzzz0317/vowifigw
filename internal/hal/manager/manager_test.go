package manager

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/hal"
)

type countingBackend struct {
	listCalls atomic.Int32
}

func (b *countingBackend) Name() string { return "counting" }

func (b *countingBackend) ListReaders(context.Context) ([]hal.ReaderDescriptor, error) {
	b.listCalls.Add(1)
	return nil, nil
}

func (b *countingBackend) Connect(context.Context, string) (hal.CardSession, error) {
	return nil, hal.ErrNoCard
}

func (b *countingBackend) Close() error { return nil }

func TestNewPreservesPollIntervalSemantics(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Second, 1500 * time.Millisecond} {
		m := New(nil, nil, interval, 2)
		if m.pollInterval != interval {
			t.Fatalf("New(%v) stored pollInterval=%v, want %v", interval, m.pollInterval, interval)
		}
	}
}

func TestRunWithNonPositivePollIntervalDoesNotStartTicker(t *testing.T) {
	for _, interval := range []time.Duration{0, -time.Second} {
		backend := &countingBackend{}
		m := New(backend, nil, interval, 2)

		ctx, cancel := context.WithCancel(context.Background())
		cancel() // Run still performs the startup scan, then should exit cleanly.
		done := make(chan struct{})
		go func() {
			m.Run(ctx)
			close(done)
		}()

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatalf("Run with pollInterval=%v did not exit", interval)
		}
		if got := backend.listCalls.Load(); got != 1 {
			t.Fatalf("Run with pollInterval=%v performed %d scans, want only the startup scan", interval, got)
		}
	}
}
