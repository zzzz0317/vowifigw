package supervisor

import (
	"context"
	"io"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	"github.com/zzzz0317/vowifigw/internal/hal"
	halmgr "github.com/zzzz0317/vowifigw/internal/hal/manager"
	"github.com/zzzz0317/vowifigw/internal/logging"
)

func TestComputeRetryBackoff(t *testing.T) {
	base := 15 * time.Second
	maxWait := 120 * time.Second

	cases := []struct {
		attempt int
		want    time.Duration
	}{
		{attempt: 0, want: 15 * time.Second},
		{attempt: 1, want: 15 * time.Second},
		{attempt: 2, want: 30 * time.Second},
		{attempt: 5, want: 120 * time.Second},
		{attempt: 10, want: 120 * time.Second},
	}

	for _, tc := range cases {
		got := computeRetryBackoff(base, maxWait, tc.attempt)
		if got != tc.want {
			t.Fatalf("attempt=%d: want %v, got %v", tc.attempt, tc.want, got)
		}
	}
}

type mockUSIMSession struct {
	iccidBytes []byte
	selected   string
}

func (s *mockUSIMSession) ATR() []byte { return []byte{0x3B, 0x90} }

func (s *mockUSIMSession) Transmit(_ context.Context, cmd []byte) ([]byte, byte, byte, error) {
	if len(cmd) < 4 {
		return nil, 0x6F, 0x00, nil
	}
	ins := cmd[1]
	switch ins {
	case 0xA4: // SELECT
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
	case 0xB0: // READ BINARY
		if s.selected == "ICCID" {
			return append([]byte(nil), s.iccidBytes...), 0x90, 0x00, nil
		}
		if s.selected == "IMSI" {
			// Encodes IMSI 234101234567890
			return []byte{0x08, 0x29, 0x43, 0x01, 0x21, 0x43, 0x65, 0x87, 0x09}, 0x90, 0x00, nil
		}
		return nil, 0x69, 0x86, nil
	case 0x20: // VERIFY
		return nil, 0x90, 0x00, nil
	default:
		return nil, 0x6D, 0x00, nil
	}
}

func (s *mockUSIMSession) Disconnect() error { return nil }

type mockHotplugBackend struct {
	mu      sync.Mutex
	readers []hal.ReaderDescriptor
	iccid   []byte
}

func (b *mockHotplugBackend) Name() string { return "mock" }

func (b *mockHotplugBackend) ListReaders(context.Context) ([]hal.ReaderDescriptor, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]hal.ReaderDescriptor(nil), b.readers...), nil
}

func (b *mockHotplugBackend) Connect(_ context.Context, readerID string) (hal.CardSession, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for _, r := range b.readers {
		if r.ID == readerID && r.CardPresent {
			return &mockUSIMSession{iccidBytes: b.iccid}, nil
		}
	}
	return nil, hal.ErrNoCard
}

func (b *mockHotplugBackend) Close() error { return nil }

func encodeICCIDBytes(iccid string) []byte {
	padded := iccid
	if len(padded) < 20 {
		padded += "FFFFFFFFFFFFFFFFFFFF"[:20-len(padded)]
	}
	out := make([]byte, 10)
	hexVal := func(c byte) byte {
		if c >= '0' && c <= '9' {
			return c - '0'
		}
		return 0x0F
	}
	for i := 0; i < 10; i++ {
		lo := hexVal(padded[2*i])
		hi := hexVal(padded[2*i+1])
		out[i] = (hi << 4) | lo
	}
	return out
}

func waitForCondition(t *testing.T, timeout time.Duration, cond func() bool, desc string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestUnplugAndReplugAutoReconnectsActiveLine(t *testing.T) {
	const testICCID = "89441012345678901234"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.EPDG.Retry.BaseInterval = 5 * time.Second
		c.EPDG.Retry.MaxInterval = 10 * time.Second
	})
	line, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:           "1",
		Name:         "UK Test",
		Enabled:      true,
		ICCID:        testICCID,
		IMSI:         "234101234567890",
		MCC:          "234",
		MNC:          "10",
		USBPortPath:  "1-1",
		EPDGOverride: "127.0.0.1",
		SIPAccounts:  []config.SIPAccount{{Username: "sim1", Password: "secret-password-1"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	backend := &mockHotplugBackend{
		iccid: encodeICCIDBytes(testICCID),
		readers: []hal.ReaderDescriptor{
			{
				ID:             "ccid:1-1:if0:s0",
				Backend:        "ccid",
				Name:           "Reader 1",
				USBPortPath:    "1-1",
				CardPresent:    true,
				DeviceInstance: "1:10",
			},
		},
	}
	logHub := logging.NewHub("error", 100, io.Discard)
	hm := halmgr.New(backend, logHub.WithModule("hal"), 0, 2)
	defer hm.Close()

	sup := NewManager(ctx, cfgMgr, hm, logHub, nil)
	defer sup.ShutdownAll()

	if _, err := hm.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sup.StartLine(line.ID); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		st := sup.ListStatuses()[0]
		return st.Phase == PhaseTunnelSetup
	}, "initial tunnel setup")

	// Unplug the USB reader completely.
	backend.mu.Lock()
	backend.readers = nil
	backend.mu.Unlock()
	if _, err := hm.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		st := sup.ListStatuses()[0]
		return st.Phase == PhaseNoCard && st.ReasonText == "SIM card or USB reader unplugged"
	}, "NO_CARD unplugged state")

	sup.mu.RLock()
	w := sup.workers[line.ID]
	sup.mu.RUnlock()
	if w == nil || !w.isRunning() {
		t.Fatal("worker runLoop exited on reader unplug instead of waiting for hotplug reconnect")
	}

	// Replug the same SIM into a different USB port path; ICCID match must wake and reconnect automatically.
	backend.mu.Lock()
	backend.readers = []hal.ReaderDescriptor{
		{
			ID:             "ccid:1-9:if0:s0",
			Backend:        "ccid",
			Name:           "Reader 1 (replugged)",
			USBPortPath:    "1-9",
			CardPresent:    true,
			DeviceInstance: "1:11",
		},
	}
	backend.mu.Unlock()
	if _, err := hm.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}

	waitForCondition(t, 2*time.Second, func() bool {
		st := sup.ListStatuses()[0]
		return st.Phase == PhaseTunnelSetup && st.USBPortPath == "1-9"
	}, "automatic reconnect on new USB port after replug")
}

func TestManualStopDoesNotAutoStartOnCardInsert(t *testing.T) {
	const testICCID = "89441012345678909999"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	line, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:           "1",
		Name:         "Manual Stop Test",
		Enabled:      true,
		ICCID:        testICCID,
		IMSI:         "234101234567890",
		MCC:          "234",
		MNC:          "10",
		USBPortPath:  "1-1",
		EPDGOverride: "127.0.0.1",
		SIPAccounts:  []config.SIPAccount{{Username: "sim1", Password: "secret-password-1"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	backend := &mockHotplugBackend{
		iccid: encodeICCIDBytes(testICCID),
		readers: []hal.ReaderDescriptor{
			{
				ID:             "ccid:1-1:if0:s0",
				Backend:        "ccid",
				Name:           "Reader 1",
				USBPortPath:    "1-1",
				CardPresent:    true,
				DeviceInstance: "1:10",
			},
		},
	}
	logHub := logging.NewHub("error", 100, io.Discard)
	hm := halmgr.New(backend, logHub.WithModule("hal"), 0, 2)
	defer hm.Close()

	sup := NewManager(ctx, cfgMgr, hm, logHub, nil)
	defer sup.ShutdownAll()

	if _, err := hm.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sup.StartLine(line.ID); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		return sup.ListStatuses()[0].Phase == PhaseTunnelSetup
	}, "initial tunnel setup")

	if err := sup.StopLine(line.ID); err != nil {
		t.Fatal(err)
	}
	if got := sup.ListStatuses()[0].Phase; got != PhaseStopped {
		t.Fatalf("after StopLine phase = %s, want STOPPED", got)
	}

	// Simulate card removal and reinsertion while manually stopped.
	backend.mu.Lock()
	backend.readers[0].CardPresent = false
	backend.mu.Unlock()
	if _, err := hm.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}
	backend.mu.Lock()
	backend.readers[0].CardPresent = true
	backend.mu.Unlock()
	if _, err := hm.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}

	time.Sleep(150 * time.Millisecond)
	sup.mu.RLock()
	w := sup.workers[line.ID]
	sup.mu.RUnlock()
	if w.isRunning() {
		t.Fatal("manually stopped worker restarted on card insert")
	}
	if got := sup.ListStatuses()[0].Phase; got != PhaseStopped {
		t.Fatalf("manually stopped line changed phase to %s on card insert", got)
	}
}

func TestManualStopAndReconnectSuppressIntermediateDownStatus(t *testing.T) {
	const testICCID = "89441012345678908888"
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	line, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:           "1",
		Name:         "Reconnect Suppress Test",
		Enabled:      true,
		ICCID:        testICCID,
		IMSI:         "234101234567890",
		MCC:          "234",
		MNC:          "10",
		USBPortPath:  "1-1",
		EPDGOverride: "127.0.0.1",
		SIPAccounts:  []config.SIPAccount{{Username: "sim1", Password: "secret-password-1"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	backend := &mockHotplugBackend{
		iccid: encodeICCIDBytes(testICCID),
		readers: []hal.ReaderDescriptor{
			{
				ID:             "ccid:1-1:if0:s0",
				Backend:        "ccid",
				Name:           "Reader 1",
				USBPortPath:    "1-1",
				CardPresent:    true,
				DeviceInstance: "1:10",
			},
		},
	}
	logHub := logging.NewHub("error", 100, io.Discard)
	hm := halmgr.New(backend, logHub.WithModule("hal"), 0, 2)
	defer hm.Close()

	sup := NewManager(ctx, cfgMgr, hm, logHub, nil)
	defer sup.ShutdownAll()

	var evMu sync.Mutex
	var events []LineStatus
	sup.OnLineStatus(func(st LineStatus) {
		evMu.Lock()
		events = append(events, st)
		evMu.Unlock()
	})
	resetEvents := func() {
		evMu.Lock()
		events = nil
		evMu.Unlock()
	}
	assertNoIntermediateDown := func(action string) {
		t.Helper()
		evMu.Lock()
		defer evMu.Unlock()
		sawStopped := false
		for _, ev := range events {
			if ev.Tunnel.State == epdg.StateDown {
				t.Fatalf("%s emitted intermediate Tunnel DOWN status: %+v", action, ev)
			}
			if ev.Phase == PhaseStopped {
				sawStopped = true
			}
		}
		if !sawStopped {
			t.Fatalf("%s did not emit PhaseStopped status: %+v", action, events)
		}
	}

	if _, err := hm.ScanOnce(ctx); err != nil {
		t.Fatal(err)
	}
	if err := sup.StartLine(line.ID); err != nil {
		t.Fatal(err)
	}
	waitForCondition(t, 2*time.Second, func() bool {
		return sup.ListStatuses()[0].Phase == PhaseTunnelSetup
	}, "initial tunnel setup")

	// Manual reconnect (StartLine on an already-running worker) calls old.Stop().
	resetEvents()
	if err := sup.StartLine(line.ID); err != nil {
		t.Fatal(err)
	}
	assertNoIntermediateDown("manual reconnect")

	waitForCondition(t, 2*time.Second, func() bool {
		return sup.ListStatuses()[0].Phase == PhaseTunnelSetup
	}, "tunnel setup after manual reconnect")

	// Manual stop (StopLine) must emit PhaseStopped without any intermediate DOWN snapshot.
	resetEvents()
	if err := sup.StopLine(line.ID); err != nil {
		t.Fatal(err)
	}
	assertNoIntermediateDown("manual stop")
}
