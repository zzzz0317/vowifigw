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

type mockICCIDSession struct {
	selected string
}

func (mockICCIDSession) ATR() []byte { return []byte{0x3B, 0x90} }

func (s *mockICCIDSession) Transmit(_ context.Context, cmd []byte) ([]byte, byte, byte, error) {
	if len(cmd) < 4 {
		return nil, 0x6F, 0x00, nil
	}
	switch cmd[1] {
	case 0xA4:
		if cmd[2] == 0x04 {
			s.selected = "USIM"
			return nil, 0x90, 0x00, nil
		}
		if len(cmd) >= 7 {
			fid := uint16(cmd[5])<<8 | uint16(cmd[6])
			switch fid {
			case 0x3F00:
				s.selected = "MF"
				return nil, 0x90, 0x00, nil
			case 0x2FE2:
				s.selected = "ICCID"
				return nil, 0x90, 0x00, nil
			case 0x6F07:
				s.selected = "IMSI"
				return nil, 0x90, 0x00, nil
			}
		}
		return nil, 0x6A, 0x82, nil
	case 0xB0:
		if s.selected == "ICCID" {
			// BCD swapped nibbles for ICCID 89441234567890123456
			return []byte{0x98, 0x44, 0x21, 0x43, 0x65, 0x87, 0x09, 0x21, 0x43, 0x65}, 0x90, 0x00, nil
		}
		if s.selected == "IMSI" {
			return []byte{0x08, 0x29, 0x43, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09}, 0x90, 0x00, nil
		}
		return nil, 0x69, 0x86, nil
	case 0x20:
		return nil, 0x90, 0x00, nil
	default:
		return nil, 0x6D, 0x00, nil
	}
}

func (mockICCIDSession) Disconnect() error { return nil }

type reenumBackend struct {
	mu      sync.Mutex
	readers []hal.ReaderDescriptor
}

func (b *reenumBackend) Name() string { return "reenum" }

func (b *reenumBackend) ListReaders(context.Context) ([]hal.ReaderDescriptor, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]hal.ReaderDescriptor(nil), b.readers...), nil
}

func (b *reenumBackend) Connect(_ context.Context, readerID string) (hal.CardSession, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.readers {
		if r.ID == readerID && r.CardPresent {
			return &mockICCIDSession{}, nil
		}
	}
	return nil, hal.ErrNoCard
}

func (b *reenumBackend) Close() error { return nil }

func TestScanOnceDetectsReEnumerationAndCarriesRemovedICCID(t *testing.T) {
	backend := &reenumBackend{
		readers: []hal.ReaderDescriptor{
			{
				ID:             "ccid:1-1:if0:s0",
				Backend:        "ccid",
				Name:           "Reader A",
				USBPortPath:    "1-1",
				CardPresent:    true,
				DeviceInstance: "1:5",
			},
		},
	}
	m := New(backend, nil, 0, 2)
	defer m.Close()

	var evMu sync.Mutex
	var events []Event
	m.OnEvent(func(ev Event) {
		evMu.Lock()
		events = append(events, ev)
		evMu.Unlock()
	})
	clearEvents := func() {
		evMu.Lock()
		events = nil
		evMu.Unlock()
	}

	ctx := context.Background()
	cards, err := m.ScanOnce(ctx)
	if err != nil || len(cards) != 1 || cards[0].ICCID != "89441234567890123456" {
		t.Fatalf("initial scan failed: err=%v cards=%+v", err, cards)
	}

	// Same reader ID with a new DeviceInstance must trigger reader_removed -> reader_added -> card_inserted.
	clearEvents()
	backend.mu.Lock()
	backend.readers[0].DeviceInstance = "1:6"
	backend.mu.Unlock()
	if _, err := m.ScanOnce(ctx); err != nil {
		t.Fatalf("re-enumeration ScanOnce: %v", err)
	}
	evMu.Lock()
	gotTypes := make([]EventType, len(events))
	for i, ev := range events {
		gotTypes[i] = ev.Type
	}
	evMu.Unlock()
	wantTypes := []EventType{EventReaderRemoved, EventReaderAdded, EventCardInserted}
	if !reflect.DeepEqual(gotTypes, wantTypes) {
		t.Fatalf("re-enumeration events = %v, want %v", gotTypes, wantTypes)
	}

	// Card removal must clear ICCID in Cards() while carrying the removed ICCID on EventCardRemoved.
	clearEvents()
	backend.mu.Lock()
	backend.readers[0].CardPresent = false
	backend.mu.Unlock()
	cards, err = m.ScanOnce(ctx)
	if err != nil || len(cards) != 1 || cards[0].Present || cards[0].ICCID != "" {
		t.Fatalf("card removal Cards() = %+v err=%v", cards, err)
	}
	evMu.Lock()
	var removedEvent *Event
	for i := range events {
		if events[i].Type == EventCardRemoved {
			removedEvent = &events[i]
			break
		}
	}
	evMu.Unlock()
	if removedEvent == nil {
		t.Fatal("EventCardRemoved not emitted")
	}
	if removedEvent.Identity.ICCID != "89441234567890123456" {
		t.Fatalf("EventCardRemoved ICCID = %q, want 89441234567890123456", removedEvent.Identity.ICCID)
	}
}

func TestWaitInitialScan(t *testing.T) {
	m := New(&countingBackend{}, nil, 0, 2)

	// Cancelled context must return false before the first scan finishes.
	cCtx, cCancel := context.WithCancel(context.Background())
	cCancel()
	if m.WaitInitialScan(cCtx) {
		t.Fatal("WaitInitialScan returned true on cancelled context before initial scan")
	}

	done := make(chan bool, 1)
	go func() {
		done <- m.WaitInitialScan(context.Background())
	}()

	time.Sleep(20 * time.Millisecond)
	if _, err := m.ScanOnce(context.Background()); err != nil {
		t.Fatalf("ScanOnce: %v", err)
	}

	select {
	case ok := <-done:
		if !ok {
			t.Fatal("WaitInitialScan returned false after ScanOnce completed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("WaitInitialScan did not unblock after ScanOnce")
	}
}
