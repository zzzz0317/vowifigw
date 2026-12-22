package hal_test

import (
	"context"
	"encoding/hex"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/hal"
	"github.com/zzzz0317/vowifigw/internal/hal/ccid"
	halmgr "github.com/zzzz0317/vowifigw/internal/hal/manager"
	"github.com/zzzz0317/vowifigw/internal/hal/usim"
)

// TestHSICQuirkATRTCKRepair verifies our pure-userspace replacement for patches/ccid/02_hsic_malformed_atr.patch:
// an ATR indicating T=1 without its final TCK XOR byte is automatically repaired!
func TestHSICQuirkATRTCKRepair(t *testing.T) {
	// Real T=1 ATR missing final TCK byte (TS=3B, T0=9F -> TD1 present + 15 hist bytes, TD1=96 -> TA2/TB2/TD2, TD2=80 -> TD3, TD3=1F -> TA4 + T=15, TA4=C7)
	// Let's use ESTKme's real 22-byte ATR and drop the final TCK byte (0xC1)
	fullATR, _ := hex.DecodeString("3B9F96801FC78031E073FE2115576573746B2E6D65C1")
	truncatedATR := fullATR[:len(fullATR)-1]

	parsed, err := ccid.ParseAndRepairATR(truncatedATR, true)
	if err != nil {
		t.Fatalf("ParseAndRepairATR failed: %v", err)
	}
	if !parsed.RepairedTCK {
		t.Fatalf("expected RepairedTCK=true for truncated T=1 ATR")
	}
	if len(parsed.Raw) != len(fullATR) || parsed.Raw[len(parsed.Raw)-1] != 0xC1 {
		t.Fatalf("synthesized TCK mismatch: got %X, want %X", parsed.Raw, fullATR)
	}
}

// TestT1BlockChainingAndWTX verifies userspace T=1 TPDU framing, S(IFS), S(WTX), and multi-block chaining.
func TestT1BlockChainingAndWTX(t *testing.T) {
	engine := ccid.NewT1Engine(16, false) // small 16B IFSC forces TX chaining!
	apdu := make([]byte, 38)              // 38B > 16B -> 3 chained TX I-blocks
	for i := range apdu {
		apdu[i] = byte(i + 1)
	}

	step := 0
	var rxCollected []byte
	sentWTX := false

	resp, err := engine.Exchange(apdu, func(tpdu []byte, _ byte) ([]byte, error) {
		pcb := tpdu[1]
		infLen := int(tpdu[2])
		inf := tpdu[3 : 3+infLen]

		// 1. S(IFS request) -> reply S(IFS response)
		if pcb == 0xC1 {
			out := []byte{0x00, 0xE1, 0x01, inf[0], 0x00}
			out[4] = out[0] ^ out[1] ^ out[2] ^ out[3]
			return out, nil
		}
		// 2. S(WTX response) from host -> now return final card I-block response (90 00)
		if pcb == 0xE3 {
			cardInf := append(append([]byte(nil), rxCollected...), 0x90, 0x00)
			out := make([]byte, 3+len(cardInf)+1)
			out[1] = 0x00 // NS=0, M=0
			out[2] = byte(len(cardInf))
			copy(out[3:], cardInf)
			var lrc byte
			for i := 0; i < len(out)-1; i++ {
				lrc ^= out[i]
			}
			out[len(out)-1] = lrc
			return out, nil
		}

		// I-block from host
		rxCollected = append(rxCollected, inf...)
		more := (pcb & 0x20) != 0
		hostNS := (pcb >> 6) & 1
		step++

		if more {
			// Acknowledge with R(next_nr)
			nextNR := hostNS ^ 1
			rPCB := byte(0x80 | (nextNR << 4))
			return []byte{0x00, rPCB, 0x00, rPCB}, nil
		}

		// On final TX I-block, test S(WTX request) time extension first!
		if !sentWTX {
			sentWTX = true
			wtxReq := []byte{0x00, 0xC3, 0x01, 0x02, 0x00}
			wtxReq[4] = wtxReq[1] ^ wtxReq[2] ^ wtxReq[3]
			return wtxReq, nil
		}
		return nil, nil
	})
	if err != nil {
		t.Fatalf("T1 Exchange error: %v", err)
	}
	if len(resp) != len(apdu)+2 || resp[len(resp)-2] != 0x90 || resp[len(resp)-1] != 0x00 {
		t.Fatalf("unexpected T1 response len=%d", len(resp))
	}
}

// mockBackend simulates multiple USB CCID readers & USIM cards to test ReaderActor atomic serialization and ICCID slot-swap tracking!
type mockBackend struct {
	mu           sync.Mutex
	readers      []hal.ReaderDescriptor
	cards        map[string]*mockUSIMCard
	connectCalls atomic.Int32
}

type mockUSIMCard struct {
	mu                 sync.Mutex
	iccidHex           string // raw EF_ICCID bytes hex
	imsiHex            string // raw EF_IMSI bytes hex
	pin                string
	tries              int
	verified           bool
	inactive           bool
	injectErr          error
	milenage           *usim.SoftMilenage
	epoch              atomic.Uint64
	resetCalls         atomic.Int32
	disconnectCalls    atomic.Int32
	verifyWithPINCalls atomic.Int32
	inTx               atomic.Int32 // detects any illegal concurrent APDU interleaving!
}

func (c *mockUSIMCard) forcePowerReset() {
	c.mu.Lock()
	c.verified = false
	c.inactive = false
	c.mu.Unlock()
	c.epoch.Add(1)
}

func (c *mockUSIMCard) injectDeactivatingError(err error) {
	c.mu.Lock()
	c.injectErr = err
	c.mu.Unlock()
}

func (c *mockUSIMCard) getTries() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tries
}

func (m *mockBackend) Name() string { return "mock" }
func (m *mockBackend) Close() error { return nil }

func (m *mockBackend) ListReaders(_ context.Context) ([]hal.ReaderDescriptor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := make([]hal.ReaderDescriptor, len(m.readers))
	copy(cp, m.readers)
	return cp, nil
}

func (m *mockBackend) Connect(_ context.Context, readerID string) (hal.CardSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connectCalls.Add(1)
	c, ok := m.cards[readerID]
	if !ok || c == nil {
		return nil, hal.ErrNoCard
	}
	if c.epoch.Load() == 0 {
		c.epoch.Store(1)
	}
	return &mockSession{card: c}, nil
}

type mockSession struct {
	card        *mockUSIMCard
	selectedFID string
	pendingResp []byte
}

func (s *mockSession) ATR() []byte { return []byte{0x3B, 0x90, 0x95, 0x80} }
func (s *mockSession) Disconnect() error {
	s.card.disconnectCalls.Add(1)
	return nil
}
func (s *mockSession) Epoch() uint64 { return s.card.epoch.Load() }
func (s *mockSession) BeginTx()      {}
func (s *mockSession) EndTx()        {}

func (s *mockSession) NeedsReset() bool {
	s.card.mu.Lock()
	defer s.card.mu.Unlock()
	return s.card.inactive
}

func (s *mockSession) Reset(_ context.Context) error {
	s.card.resetCalls.Add(1)
	s.card.mu.Lock()
	s.card.inactive = false
	s.card.verified = false
	s.card.mu.Unlock()
	s.selectedFID = ""
	s.pendingResp = nil
	s.card.epoch.Add(1)
	return nil
}

func (s *mockSession) Transmit(ctx context.Context, cmd []byte) ([]byte, byte, byte, error) {
	if s.card.inTx.Add(1) > 1 {
		panic("CONCURRENT APDU INTERLEAVING DETECTED!")
	}
	defer s.card.inTx.Add(-1)

	s.card.mu.Lock()
	if s.card.injectErr != nil {
		err := s.card.injectErr
		s.card.injectErr = nil
		s.card.inactive = true
		s.card.mu.Unlock()
		return nil, 0, 0, err
	}
	if s.card.inactive {
		s.card.mu.Unlock()
		return nil, 0, 0, &ccid.CCIDError{Op: "XfrBlock", Status: 0x41, ErrCode: ccid.ErrICCMute}
	}
	s.card.mu.Unlock()

	if len(cmd) >= 2 && cmd[0] == 0x00 && cmd[1] == 0xC0 {
		out := s.pendingResp
		s.pendingResp = nil
		return out, 0x90, 0x00, nil
	}
	// SELECT
	if len(cmd) >= 7 && cmd[0] == 0x00 && cmd[1] == 0xA4 {
		if cmd[2] == 0x04 {
			s.selectedFID = "ADF.USIM"
			return nil, 0x90, 0x00, nil
		}
		fid := hex.EncodeToString(cmd[5:7])
		s.selectedFID = fid
		if fid == "2f00" {
			// FCP with record len 24
			return []byte{0x62, 0x06, 0x82, 0x04, 0x42, 0x21, 0x00, 0x18}, 0x90, 0x00, nil
		}
		if fid == "6f42" {
			// EF_SMSP record len 28
			return []byte{0x62, 0x06, 0x82, 0x04, 0x42, 0x21, 0x00, 0x1C}, 0x90, 0x00, nil
		}
		return nil, 0x90, 0x00, nil
	}
	// READ RECORD
	if len(cmd) >= 5 && cmd[0] == 0x00 && cmd[1] == 0xB2 {
		if s.selectedFID == "2f00" && cmd[2] == 1 {
			// USIM AID record: 61 12 4F 10 A0000000871002FFFFFFFF8907090000
			rec, _ := hex.DecodeString("61124F10A0000000871002FFFFFFFF890709000000000000")
			return rec, 0x90, 0x00, nil
		}
		if s.selectedFID == "6f42" {
			// 28-byte EF_SMSP record with SMSC +16042500000 at offset 13..25
			rec := make([]byte, 28)
			smsc, _ := hex.DecodeString("07916140520000F0")
			copy(rec[13:], smsc)
			return rec, 0x90, 0x00, nil
		}
		return nil, 0x6A, 0x83, nil
	}
	// READ BINARY
	if len(cmd) >= 5 && cmd[0] == 0x00 && cmd[1] == 0xB0 {
		switch s.selectedFID {
		case "2fe2":
			b, _ := hex.DecodeString(s.card.iccidHex)
			return b, 0x90, 0x00, nil
		case "6f07":
			s.card.mu.Lock()
			locked := s.card.pin != "" && !s.card.verified
			s.card.mu.Unlock()
			if locked {
				return nil, 0x69, 0x82, nil
			}
			b, _ := hex.DecodeString(s.card.imsiHex)
			return b, 0x90, 0x00, nil
		case "6fad":
			return []byte{0x00, 0x00, 0x00, 0x03}, 0x90, 0x00, nil // 3-digit MNC
		}
	}
	// VERIFY CHV1 (supports 4-byte Case 1 and 5-byte P3=00; per ETSI TS 102 221 §11.1.9 always returns 63 CX!)
	if len(cmd) >= 4 && cmd[0] == 0x00 && cmd[1] == 0x20 {
		if len(cmd) == 4 || (len(cmd) >= 5 && cmd[4] == 0x00) {
			s.card.mu.Lock()
			tries := s.card.tries
			s.card.mu.Unlock()
			if tries == 0 {
				return nil, 0x69, 0x83, nil
			}
			return nil, 0x63, byte(0xC0 | tries), nil
		}
		s.card.verifyWithPINCalls.Add(1)
		var gotPIN []byte
		for _, b := range cmd[5:] {
			if b != 0xFF {
				gotPIN = append(gotPIN, b)
			}
		}
		s.card.mu.Lock()
		defer s.card.mu.Unlock()
		if string(gotPIN) == s.card.pin {
			s.card.verified = true
			s.card.tries = 3
			return nil, 0x90, 0x00, nil
		}
		s.card.tries--
		return nil, 0x63, byte(0xC0 | s.card.tries), nil
	}
	// USIM AUTHENTICATE (00 88 00 81 22 ...)
	if len(cmd) >= 39 && cmd[0] == 0x00 && cmd[1] == 0x88 {
		s.card.mu.Lock()
		locked := s.card.pin != "" && !s.card.verified
		s.card.mu.Unlock()
		if locked {
			return nil, 0x69, 0x82, nil
		}
		rand16 := cmd[6:22]
		autn16 := cmd[23:39]
		res, err := s.card.milenage.AuthenticateAKA(ctx, rand16, autn16)
		if err != nil {
			return nil, 0x98, 0x62, nil
		}
		var out []byte
		out = append(out, 0xDB, byte(len(res.RES)))
		out = append(out, res.RES...)
		out = append(out, byte(len(res.CK)))
		out = append(out, res.CK...)
		out = append(out, byte(len(res.IK)))
		out = append(out, res.IK...)
		s.pendingResp = out
		return nil, 0x61, byte(len(out)), nil // T=0 61xx trigger!
	}
	return nil, 0x6D, 0x00, nil
}

func TestMultiReaderConcurrencyAndSlotSwap(t *testing.T) {
	mil1, _ := usim.NewSoftMilenage("302220123456789", "00112233445566778899AABBCCDDEEFF", "AABBCCDDEEFF00112233445566778899", "")
	mil2, _ := usim.NewSoftMilenage("234150987654321", "FFEEDDCCBBAA99887766554433221100", "11223344556677889900AABBCCDDEEFF", "")

	card1 := &mockUSIMCard{
		iccidHex: "989422012345678901F2", // ICCID: 8949221032547698102
		imsiHex:  "083920221032547698",   // IMSI:  302220123456789
		pin:      "1234",
		tries:    3,
		milenage: mil1,
	}
	card2 := &mockUSIMCard{
		iccidHex: "984451098765432109F1", // ICCID: 8944159078563412901
		imsiHex:  "082943519078563412",   // IMSI:  234150987654321
		pin:      "5678",
		tries:    3,
		milenage: mil2,
	}

	mb := &mockBackend{
		readers: []hal.ReaderDescriptor{
			{ID: "ccid:1-1:if0:s0", Backend: "ccid", Name: "Reader A", USBPortPath: "1-1", CardPresent: true},
			{ID: "ccid:1-2:if0:s0", Backend: "ccid", Name: "Reader B", USBPortPath: "1-2", CardPresent: true},
		},
		cards: map[string]*mockUSIMCard{
			"ccid:1-1:if0:s0": card1,
			"ccid:1-2:if0:s0": card2,
		},
	}

	mgr := halmgr.New(mb, nil, time.Second, 2)
	defer mgr.Close()

	ctx := context.Background()
	cards, err := mgr.ScanOnce(ctx)
	if err != nil || len(cards) != 2 {
		t.Fatalf("ScanOnce failed: %v (len=%d)", err, len(cards))
	}

	iccid1 := cards[0].ICCID
	iccid2 := cards[1].ICCID
	if iccid1 == "" || iccid2 == "" || iccid1 == iccid2 {
		t.Fatalf("invalid ICCIDs read without PIN: %q vs %q", iccid1, iccid2)
	}

	// Unlock & verify IMSI + SMSC reading
	id1, err := mgr.ProbeWithPIN(ctx, "ccid:1-1:if0:s0", "1234")
	if err != nil || id1.IMSI != "302220123456789" || id1.SMSC != "+16042500000" {
		t.Fatalf("ProbeWithPIN card1 failed: err=%v imsi=%s smsc=%s", err, id1.IMSI, id1.SMSC)
	}

	// Physically SWAP card1 and card2 between USB ports 1-1 and 1-2!
	// Even though auth1 still holds old usbPort="1-1", ResolveActor MUST follow ICCID to port "1-2" and never send card1's PIN to card2!
	mb.mu.Lock()
	mb.readers[0].CardPresent = false
	mb.readers[1].CardPresent = false
	mb.mu.Unlock()
	_, _ = mgr.ScanOnce(ctx)

	card1.verified = false
	card2.verified = false
	mb.mu.Lock()
	mb.cards["ccid:1-1:if0:s0"] = card2
	mb.cards["ccid:1-2:if0:s0"] = card1
	mb.readers[0].CardPresent = true
	mb.readers[1].CardPresent = true
	mb.mu.Unlock()
	_, _ = mgr.ScanOnce(ctx)

	auth1 := mgr.NewAuthenticator("302220123456789", iccid1, "1-1", "1234") // stale port 1-1!
	auth2 := mgr.NewAuthenticator("234150987654321", iccid2, "1-2", "5678") // stale port 1-2!

	// Generate valid Milenage RAND+AUTN vectors for both cards and run 20 concurrent authentications!
	rand16, _ := hex.DecodeString("23553CBE9637A89D218AE64DAE47BF35")
	autn1 := makeTestAUTN("00112233445566778899AABBCCDDEEFF", "AABBCCDDEEFF00112233445566778899", rand16)
	autn2 := makeTestAUTN("FFEEDDCCBBAA99887766554433221100", "11223344556677889900AABBCCDDEEFF", rand16)

	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(2)
		go func() {
			defer wg.Done()
			res, aerr := auth1.AuthenticateAKA(ctx, rand16, autn1)
			if aerr != nil || len(res.CK) != 16 {
				t.Errorf("concurrent auth1 failed after slot swap: %v", aerr)
			}
		}()
		go func() {
			defer wg.Done()
			res, aerr := auth2.AuthenticateAKA(ctx, rand16, autn2)
			if aerr != nil || len(res.CK) != 16 {
				t.Errorf("concurrent auth2 failed after slot swap: %v", aerr)
			}
		}()
	}
	wg.Wait()

	if card1.tries != 3 || card2.tries != 3 {
		t.Fatalf("PIN retries were burned on wrong card! card1=%d card2=%d", card1.tries, card2.tries)
	}
}

func TestATRParsingO2T0WithT15GlobalInterface(t *testing.T) {
	atr, _ := hex.DecodeString("3B9F96801FC78031E073F62113675602440145010085")
	parsed, err := ccid.ParseAndRepairATR(atr, true)
	if err != nil {
		t.Fatalf("ParseAndRepairATR failed: %v", err)
	}
	if parsed.DefaultProto != 0 {
		t.Fatalf("expected DefaultProto=0, got %d", parsed.DefaultProto)
	}
	if !parsed.HasTA1 || parsed.TA1 != 0x96 {
		t.Fatalf("expected HasTA1=true and TA1=0x96, got has=%v ta1=0x%02X", parsed.HasTA1, parsed.TA1)
	}
	if parsed.TC2 != 0x0A {
		t.Fatalf("expected TC2=0x0A, got 0x%02X", parsed.TC2)
	}
	if parsed.IFSC != 32 {
		t.Fatalf("expected IFSC=32 (not corrupted by T=15 TA3=0xC7), got %d", parsed.IFSC)
	}
	if parsed.RepairedTCK {
		t.Fatalf("expected RepairedTCK=false")
	}
}

func TestPINSessionCachingAvoidsRedundantVerify(t *testing.T) {
	mil, _ := usim.NewSoftMilenage("234107596220364", "00112233445566778899AABBCCDDEEFF", "AABBCCDDEEFF00112233445566778899", "")
	card := &mockUSIMCard{
		iccidHex: "984411006876922972F0",
		imsiHex:  "082943107596220364",
		pin:      "1234",
		tries:    3,
		milenage: mil,
	}
	mb := &mockBackend{
		readers: []hal.ReaderDescriptor{{ID: "ccid:9-1:if0:s0", Backend: "ccid", Name: "Reader", USBPortPath: "9-1", CardPresent: true}},
		cards:   map[string]*mockUSIMCard{"ccid:9-1:if0:s0": card},
	}
	mgr := halmgr.New(mb, nil, time.Second, 2)
	defer mgr.Close()

	ctx := context.Background()
	cards, err := mgr.ScanOnce(ctx)
	if err != nil || len(cards) != 1 {
		t.Fatalf("ScanOnce failed: %v", err)
	}
	id, err := mgr.ProbeWithPIN(ctx, "ccid:9-1:if0:s0", "1234")
	if err != nil || id.IMSI == "" {
		t.Fatalf("ProbeWithPIN failed: err=%v imsi=%q", err, id.IMSI)
	}

	auth := mgr.NewAuthenticator(id.IMSI, id.ICCID, "9-1", "1234")
	rand16, _ := hex.DecodeString("23553CBE9637A89D218AE64DAE47BF35")
	autn := makeTestAUTN("00112233445566778899AABBCCDDEEFF", "AABBCCDDEEFF00112233445566778899", rand16)

	for i := 0; i < 5; i++ {
		if _, aerr := auth.AuthenticateAKA(ctx, rand16, autn); aerr != nil {
			t.Fatalf("AuthenticateAKA #%d failed: %v", i+1, aerr)
		}
	}
	if got := card.verifyWithPINCalls.Load(); got != 1 {
		t.Fatalf("expected 1 VERIFY-with-PIN across warm epoch, got %d", got)
	}

	// Simulate card cold reset / epoch change -> next AuthenticateAKA must re-verify PIN once.
	card.forcePowerReset()
	if _, aerr := auth.AuthenticateAKA(ctx, rand16, autn); aerr != nil {
		t.Fatalf("AuthenticateAKA after epoch bump failed: %v", aerr)
	}
	if got := card.verifyWithPINCalls.Load(); got != 2 {
		t.Fatalf("expected 2 VERIFY-with-PIN calls after epoch bump, got %d", got)
	}
}

func TestCCIDTransportGlitchRecoveryAndPINProtection(t *testing.T) {
	mil, _ := usim.NewSoftMilenage("234107596220364", "00112233445566778899AABBCCDDEEFF", "AABBCCDDEEFF00112233445566778899", "")
	card := &mockUSIMCard{
		iccidHex: "984411006876922972F0",
		imsiHex:  "082943107596220364",
		pin:      "1234",
		tries:    3,
		milenage: mil,
	}
	mb := &mockBackend{
		readers: []hal.ReaderDescriptor{{ID: "ccid:9-1:if0:s0", Backend: "ccid", Name: "Reader", USBPortPath: "9-1", CardPresent: true}},
		cards:   map[string]*mockUSIMCard{"ccid:9-1:if0:s0": card},
	}
	mgr := halmgr.New(mb, nil, time.Second, 2)
	defer mgr.Close()

	ctx := context.Background()
	_, err := mgr.ScanOnce(ctx)
	if err != nil {
		t.Fatalf("ScanOnce failed: %v", err)
	}

	// 1. Transient status=0x41 err=0xFE during ProbeWithPIN recovers cleanly via Reset().
	card.injectDeactivatingError(&ccid.CCIDError{Op: "XfrBlock", Status: 0x41, ErrCode: ccid.ErrICCMute})
	id, err := mgr.ProbeWithPIN(ctx, "ccid:9-1:if0:s0", "1234")
	if err != nil || id.IMSI == "" {
		t.Fatalf("ProbeWithPIN failed to recover from 0x41/0xFE: err=%v id=%+v", err, id)
	}
	if card.resetCalls.Load() != 1 || card.verifyWithPINCalls.Load() != 1 || card.getTries() != 3 {
		t.Fatalf("unexpected counters after 0x41/0xFE recovery: resets=%d verifies=%d tries=%d",
			card.resetCalls.Load(), card.verifyWithPINCalls.Load(), card.getTries())
	}

	// 2. Transient status=0x41 err=0xF4 during AuthenticateAKA recovers cleanly via Reset().
	auth := mgr.NewAuthenticator(id.IMSI, id.ICCID, "9-1", "1234")
	rand16, _ := hex.DecodeString("23553CBE9637A89D218AE64DAE47BF35")
	autn := makeTestAUTN("00112233445566778899AABBCCDDEEFF", "AABBCCDDEEFF00112233445566778899", rand16)
	card.injectDeactivatingError(&ccid.CCIDError{Op: "XfrBlock", Status: 0x41, ErrCode: ccid.ErrProcByteConflict})
	if _, aerr := auth.AuthenticateAKA(ctx, rand16, autn); aerr != nil {
		t.Fatalf("AuthenticateAKA failed to recover from 0x41/0xF4: %v", aerr)
	}
	if card.resetCalls.Load() != 2 || card.verifyWithPINCalls.Load() != 2 || card.getTries() != 3 {
		t.Fatalf("unexpected counters after 0x41/0xF4 recovery: resets=%d verifies=%d tries=%d",
			card.resetCalls.Load(), card.verifyWithPINCalls.Load(), card.getTries())
	}

	// 3. Wrong PIN must NEVER be retried (consumes exactly 1 attempt).
	wrongCard := &mockUSIMCard{
		iccidHex: "984411006876922972F1",
		imsiHex:  "082943107596220364",
		pin:      "1234",
		tries:    3,
		milenage: mil,
	}
	mb2 := &mockBackend{
		readers: []hal.ReaderDescriptor{{ID: "ccid:9-2:if0:s0", Backend: "ccid", Name: "Reader2", USBPortPath: "9-2", CardPresent: true}},
		cards:   map[string]*mockUSIMCard{"ccid:9-2:if0:s0": wrongCard},
	}
	mgr2 := halmgr.New(mb2, nil, time.Second, 2)
	defer mgr2.Close()
	_, _ = mgr2.ScanOnce(ctx)
	_, err = mgr2.ProbeWithPIN(ctx, "ccid:9-2:if0:s0", "9999")
	if err == nil || wrongCard.verifyWithPINCalls.Load() != 1 || wrongCard.getTries() != 2 {
		t.Fatalf("wrong PIN protection failed: err=%v verifies=%d tries=%d", err, wrongCard.verifyWithPINCalls.Load(), wrongCard.getTries())
	}

	// 4. Card at tries=1 (< minTries=2) must refuse to send VERIFY and return ErrPINBlocked immediately.
	lowCard := &mockUSIMCard{
		iccidHex: "984411006876922972F2",
		imsiHex:  "082943107596220364",
		pin:      "1234",
		tries:    1,
		milenage: mil,
	}
	mb3 := &mockBackend{
		readers: []hal.ReaderDescriptor{{ID: "ccid:9-3:if0:s0", Backend: "ccid", Name: "Reader3", USBPortPath: "9-3", CardPresent: true}},
		cards:   map[string]*mockUSIMCard{"ccid:9-3:if0:s0": lowCard},
	}
	mgr3 := halmgr.New(mb3, nil, time.Second, 2)
	defer mgr3.Close()
	_, _ = mgr3.ScanOnce(ctx)
	_, err = mgr3.ProbeWithPIN(ctx, "ccid:9-3:if0:s0", "1234")
	if err == nil || lowCard.verifyWithPINCalls.Load() != 0 || lowCard.getTries() != 1 {
		t.Fatalf("low-retry PIN protection failed: err=%v verifies=%d tries=%d", err, lowCard.verifyWithPINCalls.Load(), lowCard.getTries())
	}
	// Verify underlying VerifyPIN returns ErrPINBlocked directly as well.
	sess, serr := mb3.Connect(ctx, "ccid:9-3:if0:s0")
	if serr != nil {
		t.Fatalf("connect failed: %v", serr)
	}
	if _, verr := usim.VerifyPIN(ctx, sess, "1234", 2); !errors.Is(verr, hal.ErrPINBlocked) {
		t.Fatalf("expected ErrPINBlocked, got %v", verr)
	}
}

func TestScanDetectsCardAndReaderDisconnect(t *testing.T) {
	card := &mockUSIMCard{
		iccidHex: "984411006876922972F0",
		imsiHex:  "082943107596220364",
		tries:    3,
	}
	mb := &mockBackend{
		readers: []hal.ReaderDescriptor{{
			ID:          "ccid:9-1:if0:s0",
			Backend:     "ccid",
			Name:        "Reader",
			USBPortPath: "9-1",
			CardPresent: true,
		}},
		cards: map[string]*mockUSIMCard{"ccid:9-1:if0:s0": card},
	}
	mgr := halmgr.New(mb, nil, time.Second, 2)
	defer mgr.Close()

	var eventMu sync.Mutex
	var events []halmgr.EventType
	mgr.OnEvent(func(ev halmgr.Event) {
		eventMu.Lock()
		events = append(events, ev.Type)
		eventMu.Unlock()
	})
	hasEvent := func(want halmgr.EventType) bool {
		eventMu.Lock()
		defer eventMu.Unlock()
		for _, ev := range events {
			if ev == want {
				return true
			}
		}
		return false
	}

	ctx := context.Background()
	cards, err := mgr.ScanOnce(ctx)
	if err != nil || len(cards) != 1 || !cards[0].Present || cards[0].ICCID == "" {
		t.Fatalf("initial scan failed: err=%v cards=%+v", err, cards)
	}

	// 1. Card removal must be observed and the cached card session dropped/reconnected
	// on the next insertion (not reused).
	mb.mu.Lock()
	mb.readers[0].CardPresent = false
	mb.mu.Unlock()
	cards, err = mgr.ScanOnce(ctx)
	if err != nil || len(cards) != 1 || cards[0].Present || cards[0].ICCID != "" {
		t.Fatalf("card removal not reflected: err=%v cards=%+v", err, cards)
	}
	if card.disconnectCalls.Load() == 0 {
		t.Fatalf("stale card session was not disconnected after card removal")
	}
	if !hasEvent(halmgr.EventCardRemoved) {
		t.Fatalf("card_removed event was not emitted")
	}

	beforeConnects := mb.connectCalls.Load()
	mb.mu.Lock()
	mb.readers[0].CardPresent = true
	mb.mu.Unlock()
	cards, err = mgr.ScanOnce(ctx)
	if err != nil || len(cards) != 1 || !cards[0].Present || cards[0].ICCID == "" {
		t.Fatalf("card reinsertion not probed: err=%v cards=%+v", err, cards)
	}
	if mb.connectCalls.Load() <= beforeConnects {
		t.Fatalf("card reinsertion reused the stale session instead of reconnecting")
	}
	if !hasEvent(halmgr.EventCardInserted) {
		t.Fatalf("card_inserted event was not emitted")
	}

	// 2. Hot-swapped card with a different ATR (no observable empty-slot poll) must
	// invalidate the session and re-probe.
	beforeConnects = mb.connectCalls.Load()
	mb.mu.Lock()
	mb.readers[0].ATRHex = "3B909581"
	mb.mu.Unlock()
	cards, err = mgr.ScanOnce(ctx)
	if err != nil || len(cards) != 1 || !cards[0].Present || cards[0].ICCID == "" {
		t.Fatalf("card ATR change not re-probed: err=%v cards=%+v", err, cards)
	}
	if mb.connectCalls.Load() <= beforeConnects {
		t.Fatalf("card ATR change reused the stale session instead of reconnecting")
	}
	if !hasEvent(halmgr.EventCardUpdated) {
		t.Fatalf("card_updated event was not emitted")
	}

	// 3. Reader unplug must remove the actor, close its session and report empty cards.
	mb.mu.Lock()
	mb.readers = nil
	mb.mu.Unlock()
	cards, err = mgr.ScanOnce(ctx)
	if err != nil || len(cards) != 0 {
		t.Fatalf("reader removal not reflected: err=%v cards=%+v", err, cards)
	}
	if !hasEvent(halmgr.EventReaderRemoved) {
		t.Fatalf("reader_removed event was not emitted")
	}
}

func makeTestAUTN(kiHex, opcHex string, rand16 []byte) []byte {
	// Helper to build a valid 16-byte Milenage AUTN for SQN=1, AMF=8000
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)
	autn, _ := usim.GenerateTestAUTN(ki, opc, rand16, [6]byte{0, 0, 0, 0, 0, 1}, [2]byte{0x80, 0x00})
	return autn
}
