package manager

import (
	"context"
	"errors"
	"reflect"
	"sync"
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

type fakeCardSession struct{}

func (fakeCardSession) ATR() []byte { return []byte{0x3B, 0x00} }
func (fakeCardSession) Transmit(context.Context, []byte) ([]byte, byte, byte, error) {
	return nil, 0x6F, 0x00, nil
}
func (fakeCardSession) Disconnect() error { return nil }

type fakeHALBackend struct {
	name      string
	readers   []hal.ReaderDescriptor
	listCalls atomic.Int32

	mu          sync.Mutex
	connectedTo []string
}

func (b *fakeHALBackend) Name() string { return b.name }

func (b *fakeHALBackend) ListReaders(context.Context) ([]hal.ReaderDescriptor, error) {
	b.listCalls.Add(1)
	return append([]hal.ReaderDescriptor(nil), b.readers...), nil
}

func (b *fakeHALBackend) Connect(_ context.Context, readerID string) (hal.CardSession, error) {
	b.mu.Lock()
	b.connectedTo = append(b.connectedTo, readerID)
	b.mu.Unlock()
	for _, r := range b.readers {
		if r.ID == readerID && r.CardPresent {
			return fakeCardSession{}, nil
		}
	}
	return nil, hal.ErrNoCard
}

func (b *fakeHALBackend) Close() error { return nil }

func TestAutoBackendPerReaderCoexistence(t *testing.T) {
	t.Run("skips pcsc when all usb readers are free", func(t *testing.T) {
		usb := &fakeHALBackend{
			name: "ccid",
			readers: []hal.ReaderDescriptor{
				{ID: "ccid:1-1:if0:s0", Backend: "ccid", Name: "Reader A", USBPortPath: "1-1", CardPresent: true},
			},
		}
		pcscB := &fakeHALBackend{
			name: "pcsc",
			readers: []hal.ReaderDescriptor{
				{ID: "pcsc:Reader A", Backend: "pcsc", Name: "Reader A", USBPortPath: "1-1", CardPresent: true},
			},
		}
		auto := &autoBackend{usb: usb, pcsc: pcscB}
		got, err := auto.ListReaders(context.Background())
		if err != nil {
			t.Fatalf("ListReaders: %v", err)
		}
		if pcscB.listCalls.Load() != 0 {
			t.Fatalf("pcsc.ListReaders called %d times, want 0", pcscB.listCalls.Load())
		}
		if len(got) != 1 || got[0].ID != "ccid:1-1:if0:s0" {
			t.Fatalf("ListReaders = %+v, want [ccid:1-1:if0:s0]", got)
		}
	})

	t.Run("merges free usb readers with pcsc-claimed readers without duplication", func(t *testing.T) {
		usb := &fakeHALBackend{
			name: "ccid",
			readers: []hal.ReaderDescriptor{
				{ID: "ccid:1-1:if0:s0", Backend: "ccid", Name: "Reader A", USBPortPath: "1-1", CardPresent: true, Busy: false},
				{ID: "ccid:1-2:if0:s0", Backend: "ccid", Name: "Reader B", USBPortPath: "1-2", CardPresent: false, Busy: true},
			},
		}
		pcscB := &fakeHALBackend{
			name: "pcsc",
			readers: []hal.ReaderDescriptor{
				{ID: "pcsc:Reader A", Backend: "pcsc", Name: "Reader A", USBPortPath: "1-1", CardPresent: true},
				{ID: "pcsc:Reader B", Backend: "pcsc", Name: "Reader B", USBPortPath: "1-2", CardPresent: true},
			},
		}
		auto := &autoBackend{usb: usb, pcsc: pcscB}
		got, err := auto.ListReaders(context.Background())
		if err != nil {
			t.Fatalf("ListReaders: %v", err)
		}
		wantIDs := []string{"ccid:1-1:if0:s0", "pcsc:Reader B"}
		gotIDs := make([]string, 0, len(got))
		for _, r := range got {
			gotIDs = append(gotIDs, r.ID)
		}
		if !reflect.DeepEqual(gotIDs, wantIDs) {
			t.Fatalf("merged reader IDs = %v, want %v", gotIDs, wantIDs)
		}

		_, _ = auto.Connect(context.Background(), "ccid:1-1:if0:s0")
		_, _ = auto.Connect(context.Background(), "pcsc:Reader B")
		if !reflect.DeepEqual(usb.connectedTo, []string{"ccid:1-1:if0:s0"}) {
			t.Fatalf("usb connectedTo = %v, want [ccid:1-1:if0:s0]", usb.connectedTo)
		}
		if !reflect.DeepEqual(pcscB.connectedTo, []string{"pcsc:Reader B"}) {
			t.Fatalf("pcsc connectedTo = %v, want [pcsc:Reader B]", pcscB.connectedTo)
		}
	})
}

func TestActorByReader(t *testing.T) {
	backend := &fakeHALBackend{
		name: "auto",
		readers: []hal.ReaderDescriptor{
			{ID: "ccid:9-2:if0:s0", Backend: "ccid", Name: "CG Cardreader [9-2]", USBPortPath: "9-2", CardPresent: false},
			{ID: "pcsc:Alcor Micro", Backend: "pcsc", Name: "Alcor Micro USB Reader", USBPortPath: "1-2", CardPresent: true},
		},
	}
	m := New(backend, nil, time.Second, 2)
	defer m.Close()

	if _, err := m.ScanOnce(context.Background()); err != nil {
		t.Fatalf("ScanOnce: %v", err)
	}

	for _, tc := range []struct {
		ref    string
		wantID string
	}{
		{"", "pcsc:Alcor Micro"},
		{"ccid:9-2:if0:s0", "ccid:9-2:if0:s0"},
		{"Alcor Micro", "pcsc:Alcor Micro"},
		{"cg cardreader", "ccid:9-2:if0:s0"},
	} {
		act, err := m.ActorByReader(tc.ref)
		if err != nil {
			t.Fatalf("ActorByReader(%q): %v", tc.ref, err)
		}
		if got := act.Identity().ReaderID; got != tc.wantID {
			t.Fatalf("ActorByReader(%q) = %q, want %q", tc.ref, got, tc.wantID)
		}
	}

	if _, err := m.ActorByReader("nonexistent"); !errors.Is(err, hal.ErrReaderNotFound) {
		t.Fatalf("ActorByReader(nonexistent) err = %v, want ErrReaderNotFound", err)
	}
}
