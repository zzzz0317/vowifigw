package pcsc

/*
#cgo pkg-config: libpcsclite
#include <winscard.h>
#include <reader.h>
#include <stdlib.h>
*/
import "C"

import (
	"context"
	"encoding/hex"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"unsafe"

	"github.com/zzzz0317/vowifigw/internal/hal"
)

// Backend implements hal.Backend over standard libpcsclite (compatible with Ubuntu 26.04 pcscd 2.4.1+).
type Backend struct {
	mu        sync.Mutex
	logger    *slog.Logger
	apduTrace bool
}

func NewBackend(logger *slog.Logger, apduTrace bool) *Backend {
	if logger == nil {
		logger = slog.Default()
	}
	return &Backend{
		logger:    logger,
		apduTrace: apduTrace,
	}
}

func (b *Backend) Name() string { return "pcsc" }

func (b *Backend) Close() error { return nil }

func (b *Backend) ListReaders(_ context.Context) ([]hal.ReaderDescriptor, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	var hCtx C.SCARDCONTEXT
	rc := C.SCardEstablishContext(C.SCARD_SCOPE_SYSTEM, nil, nil, &hCtx)
	if rc != C.SCARD_S_SUCCESS {
		return nil, fmt.Errorf("pcsc: SCardEstablishContext failed (is pcscd running?): 0x%08X", uint32(rc))
	}
	defer C.SCardReleaseContext(hCtx)

	var readersLen C.DWORD
	rc = C.SCardListReaders(hCtx, nil, nil, &readersLen)
	if rc == C.SCARD_E_NO_READERS_AVAILABLE || readersLen == 0 {
		return nil, nil
	}
	if rc != C.SCARD_S_SUCCESS {
		return nil, fmt.Errorf("pcsc: SCardListReaders length failed: 0x%08X", uint32(rc))
	}

	buf := make([]byte, int(readersLen))
	rc = C.SCardListReaders(hCtx, nil, (*C.char)(unsafe.Pointer(&buf[0])), &readersLen)
	if rc != C.SCARD_S_SUCCESS {
		return nil, fmt.Errorf("pcsc: SCardListReaders failed: 0x%08X", uint32(rc))
	}

	names := splitMultiString(buf[:int(readersLen)])
	out := make([]hal.ReaderDescriptor, 0, len(names))

	for i, name := range names {
		cName := C.CString(name)
		var st C.SCARD_READERSTATE
		st.szReader = cName
		st.dwCurrentState = C.SCARD_STATE_UNAWARE
		sRc := C.SCardGetStatusChange(hCtx, 0, &st, 1)
		present := false
		var atrHex string
		if sRc == C.SCARD_S_SUCCESS {
			ev := uint64(st.dwEventState)
			present = (ev&uint64(C.SCARD_STATE_PRESENT)) != 0 && (ev&uint64(C.SCARD_STATE_EMPTY)) == 0
			if present && st.cbAtr > 0 && st.cbAtr <= C.MAX_ATR_SIZE {
				atrBytes := C.GoBytes(unsafe.Pointer(&st.rgbAtr[0]), C.int(st.cbAtr))
				atrHex = strings.ToUpper(hex.EncodeToString(atrBytes))
			}
		}
		portPath := resolvePCSCPortPath(hCtx, cName)
		C.free(unsafe.Pointer(cName))

		out = append(out, hal.ReaderDescriptor{
			ID:          "pcsc:" + name,
			Backend:     "pcsc",
			Name:        name,
			USBPortPath: portPath,
			SlotIndex:   uint8(i),
			CardPresent: present,
			ATRHex:      atrHex,
		})
	}
	return out, nil
}

func (b *Backend) Connect(_ context.Context, readerID string) (hal.CardSession, error) {
	readerName := strings.TrimPrefix(readerID, "pcsc:")

	var hCtx C.SCARDCONTEXT
	rc := C.SCardEstablishContext(C.SCARD_SCOPE_SYSTEM, nil, nil, &hCtx)
	if rc != C.SCARD_S_SUCCESS {
		return nil, fmt.Errorf("pcsc: SCardEstablishContext: 0x%08X", uint32(rc))
	}

	cName := C.CString(readerName)
	defer C.free(unsafe.Pointer(cName))

	var hCard C.SCARDHANDLE
	var activeProto C.DWORD
	rc = C.SCardConnect(
		hCtx,
		cName,
		C.SCARD_SHARE_SHARED,
		C.SCARD_PROTOCOL_T0|C.SCARD_PROTOCOL_T1,
		&hCard,
		&activeProto,
	)
	if rc != C.SCARD_S_SUCCESS {
		C.SCardReleaseContext(hCtx)
		if rc == C.SCARD_E_NO_SMARTCARD || rc == C.SCARD_W_REMOVED_CARD {
			return nil, hal.ErrNoCard
		}
		return nil, fmt.Errorf("pcsc: SCardConnect(%s): 0x%08X", readerName, uint32(rc))
	}

	// Read ATR via SCardStatus
	var state, proto C.DWORD
	var atrBuf [C.MAX_ATR_SIZE]C.BYTE
	atrLen := C.DWORD(C.MAX_ATR_SIZE)
	var rNameLen C.DWORD
	var atr []byte
	if C.SCardStatus(hCard, nil, &rNameLen, &state, &proto, &atrBuf[0], &atrLen) == C.SCARD_S_SUCCESS && atrLen > 0 {
		atr = C.GoBytes(unsafe.Pointer(&atrBuf[0]), C.int(atrLen))
	}

	sess := &pcscSession{
		backend:  b,
		readerID: readerID,
		hCtx:     hCtx,
		hCard:    hCard,
		proto:    activeProto,
		atr:      atr,
	}
	sess.epoch.Store(1)
	return sess, nil
}

type pcscSession struct {
	mu       sync.Mutex
	backend  *Backend
	readerID string
	hCtx     C.SCARDCONTEXT
	hCard    C.SCARDHANDLE
	proto    C.DWORD
	atr      []byte
	epoch    atomic.Uint64
	closed   bool
}

func (s *pcscSession) ATR() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.atr...)
}

func (s *pcscSession) Epoch() uint64 {
	return s.epoch.Load()
}

func (s *pcscSession) NeedsReset() bool { return false }
func (s *pcscSession) BeginTx()         {}
func (s *pcscSession) EndTx()           {}

func (s *pcscSession) Reset(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return hal.ErrNoCard
	}
	var activeProto C.DWORD
	rc := C.SCardReconnect(
		s.hCard,
		C.SCARD_SHARE_SHARED,
		C.SCARD_PROTOCOL_T0|C.SCARD_PROTOCOL_T1,
		C.SCARD_RESET_CARD,
		&activeProto,
	)
	if rc != C.SCARD_S_SUCCESS {
		return fmt.Errorf("pcsc: SCardReconnect: 0x%08X", uint32(rc))
	}
	s.proto = activeProto
	var state, proto C.DWORD
	var atrBuf [C.MAX_ATR_SIZE]C.BYTE
	atrLen := C.DWORD(C.MAX_ATR_SIZE)
	var rNameLen C.DWORD
	if C.SCardStatus(s.hCard, nil, &rNameLen, &state, &proto, &atrBuf[0], &atrLen) == C.SCARD_S_SUCCESS && atrLen > 0 {
		s.atr = C.GoBytes(unsafe.Pointer(&atrBuf[0]), C.int(atrLen))
	}
	s.epoch.Add(1)
	return nil
}

func (s *pcscSession) Transmit(_ context.Context, cmd []byte) ([]byte, byte, byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil, 0, 0, hal.ErrNoCard
	}
	if len(cmd) < 4 {
		return nil, 0, 0, fmt.Errorf("pcsc: APDU too short")
	}
	if s.backend.apduTrace {
		s.backend.logger.Debug("PCSC APDU TX", slog.String("reader", s.readerID), slog.String("hex", strings.ToUpper(hex.EncodeToString(cmd))))
	}

	var pioSend *C.SCARD_IO_REQUEST
	if s.proto == C.SCARD_PROTOCOL_T1 {
		pioSend = &C.g_rgSCardT1Pci
	} else {
		pioSend = &C.g_rgSCardT0Pci
	}

	rxBuf := make([]byte, 4096)
	rxLen := C.DWORD(len(rxBuf))

	// Wrap in SCardBeginTransaction so external PC/SC clients cannot interleave
	txRc := C.SCardBeginTransaction(s.hCard)
	rc := C.SCardTransmit(
		s.hCard,
		pioSend,
		(*C.BYTE)(unsafe.Pointer(&cmd[0])),
		C.DWORD(len(cmd)),
		nil,
		(*C.BYTE)(unsafe.Pointer(&rxBuf[0])),
		&rxLen,
	)
	if txRc == C.SCARD_S_SUCCESS {
		C.SCardEndTransaction(s.hCard, C.SCARD_LEAVE_CARD)
	}

	if rc != C.SCARD_S_SUCCESS {
		return nil, 0, 0, fmt.Errorf("pcsc: SCardTransmit: 0x%08X", uint32(rc))
	}
	got := int(rxLen)
	if got < 2 {
		return nil, 0, 0, fmt.Errorf("pcsc: response too short (%d)", got)
	}
	sw1 := rxBuf[got-2]
	sw2 := rxBuf[got-1]
	data := append([]byte(nil), rxBuf[:got-2]...)
	return data, sw1, sw2, nil
}

func (s *pcscSession) Disconnect() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true
	C.SCardDisconnect(s.hCard, C.SCARD_LEAVE_CARD)
	C.SCardReleaseContext(s.hCtx)
	return nil
}

func splitMultiString(b []byte) []string {
	var out []string
	start := 0
	for i, c := range b {
		if c == 0 {
			if i > start {
				out = append(out, string(b[start:i]))
			}
			start = i + 1
		}
	}
	return out
}

func resolvePCSCPortPath(hCtx C.SCARDCONTEXT, cReaderName *C.char) string {
	var hCard C.SCARDHANDLE
	var proto C.DWORD
	rc := C.SCardConnect(hCtx, cReaderName, C.SCARD_SHARE_DIRECT, C.SCARD_PROTOCOL_T0|C.SCARD_PROTOCOL_T1, &hCard, &proto)
	if rc != C.SCARD_S_SUCCESS {
		return ""
	}
	defer C.SCardDisconnect(hCard, C.SCARD_LEAVE_CARD)

	var attr [4]C.BYTE
	attrLen := C.DWORD(4)
	if C.SCardGetAttrib(hCard, C.SCARD_ATTR_CHANNEL_ID, &attr[0], &attrLen) != C.SCARD_S_SUCCESS || attrLen < 4 {
		return ""
	}
	v := uint32(attr[0]) | uint32(attr[1])<<8 | uint32(attr[2])<<16 | uint32(attr[3])<<24
	if (v >> 16) != 0x0020 {
		return ""
	}
	bus := int((v >> 8) & 0xFF)
	devNum := int(v & 0xFF)

	entries, err := filepath.Glob("/sys/bus/usb/devices/*")
	if err != nil {
		return ""
	}
	for _, dir := range entries {
		bRaw, err1 := os.ReadFile(filepath.Join(dir, "busnum"))
		dRaw, err2 := os.ReadFile(filepath.Join(dir, "devnum"))
		if err1 != nil || err2 != nil {
			continue
		}
		bNum, _ := strconv.Atoi(strings.TrimSpace(string(bRaw)))
		dNum, _ := strconv.Atoi(strings.TrimSpace(string(dRaw)))
		if bNum == bus && dNum == devNum {
			return filepath.Base(dir)
		}
	}
	return ""
}
