package ccid

/*
#cgo pkg-config: libusb-1.0
#include <libusb.h>
#include <stdlib.h>

static const struct libusb_interface_descriptor* get_altsetting(const struct libusb_config_descriptor *cfg, int if_idx, int alt_idx) {
	return &cfg->interface[if_idx].altsetting[alt_idx];
}

static int get_num_altsetting(const struct libusb_config_descriptor *cfg, int if_idx) {
	return cfg->interface[if_idx].num_altsetting;
}

static const struct libusb_endpoint_descriptor* get_endpoint(const struct libusb_interface_descriptor *alt, int ep_idx) {
	return &alt->endpoint[ep_idx];
}
*/
import "C"

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/zzzz0317/vowifigw/internal/hal"
)

// USBBackend implements hal.Backend directly in userspace over libusb-1.0 CCID,
// completely eliminating any host dependency on /usr/sbin/pcscd!
type USBBackend struct {
	mu               sync.Mutex
	ctx              *C.libusb_context
	logger           *slog.Logger
	apduTrace        bool
	apduTimeout      int // milliseconds
	closed           bool
	activeConns      map[string]*usbCardSession
	nameCache        map[string]string
	speedMu          sync.RWMutex
	safeSpeedReaders map[string]bool
}

// NewUSBBackend initializes a userspace libusb-1.0 context for CCID smart card readers.
func NewUSBBackend(logger *slog.Logger, timeoutMs int, apduTrace bool) (*USBBackend, error) {
	if logger == nil {
		logger = slog.Default()
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}
	ctx, err := newLibusbContext()
	if err != nil {
		return nil, err
	}
	return &USBBackend{
		ctx:              ctx,
		logger:           logger,
		apduTrace:        apduTrace,
		apduTimeout:      timeoutMs,
		activeConns:      make(map[string]*usbCardSession),
		nameCache:        make(map[string]string),
		safeSpeedReaders: make(map[string]bool),
	}, nil
}

func newLibusbContext() (*C.libusb_context, error) {
	var ctx *C.libusb_context
	if rc := C.libusb_init(&ctx); rc != 0 {
		return nil, fmt.Errorf("ccid: libusb_init failed: %s (%d)", usbErrStr(rc), int(rc))
	}
	return ctx, nil
}

func (b *USBBackend) isSafeSpeed(readerID string) bool {
	b.speedMu.RLock()
	v := b.safeSpeedReaders[readerID]
	b.speedMu.RUnlock()
	return v
}

func (b *USBBackend) markSafeSpeed(readerID string) {
	b.speedMu.Lock()
	b.safeSpeedReaders[readerID] = true
	b.speedMu.Unlock()
}

func (b *USBBackend) Name() string { return "ccid" }

func (b *USBBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	for id, s := range b.activeConns {
		_ = s.closeInternal()
		delete(b.activeConns, id)
	}
	if b.ctx != nil {
		C.libusb_exit(b.ctx)
		b.ctx = nil
	}
	return nil
}

type discoveredCCID struct {
	portPath string
	vid      uint16
	pid      uint16
	bus      uint8
	addr     uint8
	ifNum    uint8
	altSet   uint8
	epOut    uint8
	epIn     uint8
	maxInPkt int
	name     string
	cls      ClassDescriptor
}

func (b *USBBackend) scanDevices() ([]discoveredCCID, error) {
	// Enumerate with a fresh libusb context on every call. libusb caches its
	// device list and only adds hotplugged devices after receiving udev events;
	// those events are not delivered inside containers (no udev daemon/netns
	// event stream). A fresh context re-scans sysfs and sees readers attached
	// after startup (e.g. Docker bind-mounted /dev/bus/usb).
	ctx, err := newLibusbContext()
	if err != nil {
		return nil, err
	}
	defer C.libusb_exit(ctx)

	var list **C.libusb_device
	n := C.libusb_get_device_list(ctx, &list)
	if n < 0 {
		return nil, fmt.Errorf("ccid: libusb_get_device_list: %s", usbErrStr(C.int(n)))
	}
	defer C.libusb_free_device_list(list, 1)

	devs := unsafe.Slice(list, int(n))
	var found []discoveredCCID

	for _, dev := range devs {
		var desc C.struct_libusb_device_descriptor
		if C.libusb_get_device_descriptor(dev, &desc) != 0 {
			continue
		}
		var cfg *C.struct_libusb_config_descriptor
		if C.libusb_get_active_config_descriptor(dev, &cfg) != 0 {
			if C.libusb_get_config_descriptor(dev, 0, &cfg) != 0 {
				continue
			}
		}

		numIf := int(cfg.bNumInterfaces)
		for ifIdx := 0; ifIdx < numIf; ifIdx++ {
			numAlt := int(C.get_num_altsetting(cfg, C.int(ifIdx)))
			for altIdx := 0; altIdx < numAlt; altIdx++ {
				alt := C.get_altsetting(cfg, C.int(ifIdx), C.int(altIdx))
				vid := uint16(desc.idVendor)
				pid := uint16(desc.idProduct)
				isCCID := uint8(alt.bInterfaceClass) == USBClassSmartCard ||
					(vid == VendorHSIC && pid == ProductHSIC)
				if !isCCID {
					continue
				}

				var epOut, epIn uint8
				var maxInPkt int
				for epIdx := 0; epIdx < int(alt.bNumEndpoints); epIdx++ {
					ep := C.get_endpoint(alt, C.int(epIdx))
					transferType := uint8(ep.bmAttributes) & 0x03
					if transferType != C.LIBUSB_TRANSFER_TYPE_BULK {
						continue
					}
					addr := uint8(ep.bEndpointAddress)
					if (addr & C.LIBUSB_ENDPOINT_IN) != 0 {
						if epIn == 0 {
							epIn = addr
							maxInPkt = int(ep.wMaxPacketSize)
						}
					} else {
						if epOut == 0 {
							epOut = addr
						}
					}
				}
				if epOut == 0 || epIn == 0 {
					continue
				}

				var extraBytes []byte
				if alt.extra != nil && alt.extra_length > 0 {
					extraBytes = C.GoBytes(unsafe.Pointer(alt.extra), alt.extra_length)
				}
				clsDesc, _ := ParseClassDescriptor(extraBytes)
				portPath := getDevicePortPath(dev)
				bus := uint8(C.libusb_get_bus_number(dev))
				addr := uint8(C.libusb_get_device_address(dev))
				name := b.resolveProductName(dev, desc, portPath, bus, addr, vid, pid)

				found = append(found, discoveredCCID{
					portPath: portPath,
					vid:      vid,
					pid:      pid,
					bus:      bus,
					addr:     addr,
					ifNum:    uint8(alt.bInterfaceNumber),
					altSet:   uint8(alt.bAlternateSetting),
					epOut:    epOut,
					epIn:     epIn,
					maxInPkt: maxInPkt,
					name:     name,
					cls:      clsDesc,
				})
				break
			}
		}
		C.libusb_free_config_descriptor(cfg)
	}
	return found, nil
}

// ListReaders enumerates all USB CCID reader slots and queries non-intrusive card presence.
func (b *USBBackend) ListReaders(_ context.Context) ([]hal.ReaderDescriptor, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, fmt.Errorf("ccid backend closed")
	}

	devs, err := b.scanDevices()
	if err != nil {
		return nil, err
	}

	var out []hal.ReaderDescriptor
	for _, d := range devs {
		for slot := uint8(0); slot <= d.cls.MaxSlotIndex; slot++ {
			id := fmt.Sprintf("ccid:%s:if%d:s%d", d.portPath, d.ifNum, slot)
			rd := hal.ReaderDescriptor{
				ID:             id,
				Backend:        "ccid",
				Name:           fmt.Sprintf("%s [%s]", d.name, d.portPath),
				USBPortPath:    d.portPath,
				VendorID:       d.vid,
				ProductID:      d.pid,
				SlotIndex:      slot,
				DeviceInstance: fmt.Sprintf("%d:%d", d.bus, d.addr),
			}

			// If we already hold an open active session on the exact same USB device instance, use its live state without disturbing APDUs!
			if active, ok := b.activeConns[id]; ok && active.info.bus == d.bus && active.info.addr == d.addr {
				rd.CardPresent, rd.ATRHex = active.liveStatus()
				out = append(out, rd)
				continue
			}

			// If another slot on the same USB interface is already claimed, probe via that handle only when idle.
			if sib := b.findSiblingSession(d.bus, d.addr, d.ifNum); sib != nil {
				rd.CardPresent, rd.ATRHex = sib.probeSiblingSlot(slot)
				out = append(out, rd)
				continue
			}

			// Briefly probe GetSlotStatus (or PowerOn fallback for quirky HSIC 1d99:0016 firmware)
			present, atrHex, busy := b.probeSlotPresence(d, slot)
			rd.CardPresent = present
			rd.ATRHex = atrHex
			rd.Busy = busy
			out = append(out, rd)
		}
	}
	return out, nil
}

// Connect opens the USB CCID interface, powers on the SIM card (trying auto/3V/1.8V/5V),
// negotiates PPS/parameters if needed, and returns a ready CardSession.
func (b *USBBackend) Connect(_ context.Context, readerID string) (hal.CardSession, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, fmt.Errorf("ccid backend closed")
	}

	devs, err := b.scanDevices()
	if err != nil {
		return nil, err
	}

	var target *discoveredCCID
	var targetSlot uint8
	for i := range devs {
		d := &devs[i]
		for slot := uint8(0); slot <= d.cls.MaxSlotIndex; slot++ {
			id := fmt.Sprintf("ccid:%s:if%d:s%d", d.portPath, d.ifNum, slot)
			if id == readerID {
				target = d
				targetSlot = slot
				break
			}
		}
		if target != nil {
			break
		}
	}
	if target == nil {
		return nil, fmt.Errorf("%w: %s", hal.ErrReaderNotFound, readerID)
	}

	if existing, ok := b.activeConns[readerID]; ok {
		if existing.info.bus == target.bus && existing.info.addr == target.addr {
			existing.mu.Lock()
			closed := existing.closed || existing.handle == nil
			existing.mu.Unlock()
			if !closed {
				return existing, nil
			}
		}
		delete(b.activeConns, readerID)
	}

	handle, libCtx, err := b.openInterface(*target)
	if err != nil {
		return nil, err
	}

	sess := &usbCardSession{
		backend:           b,
		readerID:          readerID,
		info:              *target,
		slot:              targetSlot,
		handle:            handle,
		libCtx:            libCtx,
		forceDefaultSpeed: b.isSafeSpeed(readerID),
	}

	if err := sess.powerOnAndInit(); err != nil {
		_ = sess.closeInternal()
		return nil, err
	}

	b.activeConns[readerID] = sess
	return sess, nil
}

func (b *USBBackend) openInterface(d discoveredCCID) (*C.libusb_device_handle, *C.libusb_context, error) {
	// Use a fresh context so devices added after startup are visible too.
	ctx, err := newLibusbContext()
	if err != nil {
		return nil, nil, err
	}
	fail := func(err error) (*C.libusb_device_handle, *C.libusb_context, error) {
		C.libusb_exit(ctx)
		return nil, nil, err
	}

	var list **C.libusb_device
	n := C.libusb_get_device_list(ctx, &list)
	if n < 0 {
		return fail(fmt.Errorf("ccid: list devices: %s", usbErrStr(C.int(n))))
	}
	defer C.libusb_free_device_list(list, 1)

	devs := unsafe.Slice(list, int(n))
	for _, dev := range devs {
		if uint8(C.libusb_get_bus_number(dev)) == d.bus && uint8(C.libusb_get_device_address(dev)) == d.addr {
			var h *C.libusb_device_handle
			rc := C.libusb_open(dev, &h)
			if rc != 0 {
				return fail(fmt.Errorf("ccid: libusb_open(%s): %s (check udev permissions or pcscd conflict)", d.portPath, usbErrStr(rc)))
			}
			_ = C.libusb_set_auto_detach_kernel_driver(h, 1)
			rc = C.libusb_claim_interface(h, C.int(d.ifNum))
			if rc != 0 {
				C.libusb_close(h)
				if rc == C.LIBUSB_ERROR_BUSY {
					return fail(fmt.Errorf("%w: USB interface %s claimed by another process (e.g. pcscd)", hal.ErrReaderBusy, d.portPath))
				}
				return fail(fmt.Errorf("ccid: libusb_claim_interface(%s): %s", d.portPath, usbErrStr(rc)))
			}
			if d.altSet != 0 {
				C.libusb_set_interface_alt_setting(h, C.int(d.ifNum), C.int(d.altSet))
			}
			return h, ctx, nil
		}
	}
	return fail(fmt.Errorf("%w: USB device %s disappeared", hal.ErrReaderNotFound, d.portPath))
}

func (b *USBBackend) probeSlotPresence(d discoveredCCID, slot uint8) (bool, string, bool) {
	h, libCtx, err := b.openInterface(d)
	if err != nil {
		return false, "", errors.Is(err, hal.ErrReaderBusy)
	}
	tmp := &usbCardSession{
		backend: b,
		info:    d,
		slot:    slot,
		handle:  h,
		libCtx:  libCtx,
	}
	defer func() { _ = tmp.closeInternal() }()

	// Standard CCID GetSlotStatus
	hdr := BuildHeader(MsgPCtoRDRGetSlotStatus, 0, slot, tmp.nextSeq(), 0, 0, 0)
	resp, err := tmp.bulkExchange(hdr, 1200)
	if err == nil && resp.ICCStatus() != ICCStatusAbsent {
		return true, "", false
	}

	// Quirk fix for HSIC 1d99:0016: GetSlotStatus firmware bug ALWAYS answers ICCStatusAbsent!
	// Probe via quick IccPowerOn + IccPowerOff to detect physical SIM presence without host libccid patches.
	if d.vid == VendorHSIC && d.pid == ProductHSIC {
		if atr, perr := tmp.sendPowerOn(); perr == nil && len(atr) > 0 {
			_, _ = tmp.bulkExchange(BuildHeader(MsgPCtoRDRIccPowerOff, 0, slot, tmp.nextSeq(), 0, 0, 0), 1000)
			return true, strings.ToUpper(hex.EncodeToString(atr)), false
		}
	}
	return false, "", false
}

func (b *USBBackend) findSiblingSession(bus, addr, ifNum uint8) *usbCardSession {
	for _, s := range b.activeConns {
		if s.info.bus == bus && s.info.addr == addr && s.info.ifNum == ifNum {
			return s
		}
	}
	return nil
}

func (b *USBBackend) resolveProductName(dev *C.libusb_device, desc C.struct_libusb_device_descriptor, portPath string, bus, addr uint8, vid, pid uint16) string {
	cacheKey := fmt.Sprintf("%d:%d:%04x:%04x", bus, addr, vid, pid)
	if cached, ok := b.nameCache[cacheKey]; ok && cached != "" {
		return cached
	}

	// Read from Linux sysfs first to avoid any EP0 USB traffic on active readers.
	base := filepath.Join("/sys/bus/usb/devices", portPath)
	mfgBytes, _ := os.ReadFile(filepath.Join(base, "manufacturer"))
	prodBytes, _ := os.ReadFile(filepath.Join(base, "product"))
	if full := strings.TrimSpace(strings.TrimSpace(string(mfgBytes)) + " " + strings.TrimSpace(string(prodBytes))); full != "" {
		b.nameCache[cacheKey] = full
		return full
	}

	// Never call libusb_open on a device that already has an active claimed session.
	for _, s := range b.activeConns {
		if s.info.bus == bus && s.info.addr == addr {
			if s.info.name != "" {
				return s.info.name
			}
			return fmt.Sprintf("USB CCID Reader (%04x:%04x)", vid, pid)
		}
	}

	full := readUSBProductName(dev, desc, vid, pid)
	b.nameCache[cacheKey] = full
	return full
}

type usbCardSession struct {
	mu                sync.Mutex
	backend           *USBBackend
	readerID          string
	info              discoveredCCID
	slot              uint8
	handle            *C.libusb_device_handle
	libCtx            *C.libusb_context
	seq               atomic.Uint32
	inTx              atomic.Int32
	lastOKNano        atomic.Int64
	epoch             atomic.Uint64
	cardInactive      atomic.Bool
	cardPresent       atomic.Bool
	atrHex            atomic.Value
	atr               []byte
	parsed            ParsedATR
	proto             int // 0 = T=0, 1 = T=1
	t1                *T1Engine
	forceDefaultSpeed bool
	closed            bool
}

func (s *usbCardSession) ATR() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.atr...)
}

func (s *usbCardSession) cachedATRHex() string {
	if v, ok := s.atrHex.Load().(string); ok {
		return v
	}
	return ""
}

func (s *usbCardSession) Epoch() uint64 {
	return s.epoch.Load()
}

func (s *usbCardSession) NeedsReset() bool {
	return s.cardInactive.Load()
}

func (s *usbCardSession) BeginTx() {
	s.inTx.Add(1)
}

func (s *usbCardSession) EndTx() {
	s.inTx.Add(-1)
}

func (s *usbCardSession) Reset(_ context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.handle == nil {
		return hal.ErrNoCard
	}
	s.forceDefaultSpeed = s.forceDefaultSpeed || s.backend.isSafeSpeed(s.readerID)
	offCmd := BuildHeader(MsgPCtoRDRIccPowerOff, 0, s.slot, s.nextSeq(), 0, 0, 0)
	_, _ = s.bulkExchange(offCmd, 500)
	time.Sleep(40 * time.Millisecond)
	return s.powerOnAndInit()
}

func (s *usbCardSession) nextSeq() uint8 {
	return uint8(s.seq.Add(1) - 1)
}

func (s *usbCardSession) liveStatus() (bool, string) {
	if s.inTx.Load() > 0 || !s.mu.TryLock() {
		return s.cardPresent.Load(), s.cachedATRHex()
	}
	defer s.mu.Unlock()
	if s.closed || s.handle == nil {
		s.cardPresent.Store(false)
		return false, s.cachedATRHex()
	}
	if s.info.vid == VendorHSIC && s.info.pid == ProductHSIC {
		// Never trust GetSlotStatus on HSIC (it always reports "absent"), so probe
		// the already-powered card with a side-effect-free GET CHALLENGE APDU.
		// Any response, even an unsupported-command status word, proves presence.
		if _, _, _, err := s.transmitLocked([]byte{0x00, 0x84, 0x00, 0x00, 0x08}); err != nil {
			var ccErr *CCIDError
			if errors.As(err, &ccErr) &&
				(ccErr.ICCStatus() == ICCStatusPresentActive || ccErr.ICCStatus() == ICCStatusPresentInactive) {
				// The card answered at the CCID level (active or inactive): still seated.
				s.cardPresent.Store(true)
				return true, s.cachedATRHex()
			}
			s.cardPresent.Store(false)
			return false, s.cachedATRHex()
		}
		s.cardPresent.Store(true)
		return true, s.cachedATRHex()
	}
	resp, err := s.bulkExchange(BuildHeader(MsgPCtoRDRGetSlotStatus, 0, s.slot, s.nextSeq(), 0, 0, 0), 1500)
	if err != nil {
		s.cardPresent.Store(false)
		return false, s.cachedATRHex()
	}
	switch resp.ICCStatus() {
	case ICCStatusAbsent:
		s.cardPresent.Store(false)
		return false, s.cachedATRHex()
	case ICCStatusPresentInactive:
		s.cardInactive.Store(true)
		s.cardPresent.Store(true)
		return true, s.cachedATRHex()
	default:
		s.lastOKNano.Store(time.Now().UnixNano())
		s.cardPresent.Store(true)
		return true, s.cachedATRHex()
	}
}

func (s *usbCardSession) probeSiblingSlot(slot uint8) (bool, string) {
	if s.inTx.Load() > 0 || !s.mu.TryLock() {
		return false, ""
	}
	defer s.mu.Unlock()
	if s.closed || s.handle == nil {
		return false, ""
	}
	if s.info.vid == VendorHSIC && s.info.pid == ProductHSIC {
		return false, ""
	}
	resp, err := s.bulkExchange(BuildHeader(MsgPCtoRDRGetSlotStatus, 0, slot, s.nextSeq(), 0, 0, 0), 1200)
	if err == nil && resp.ICCStatus() != ICCStatusAbsent {
		return true, ""
	}
	return false, ""
}

func (s *usbCardSession) sendPowerOn() ([]byte, error) {
	// Voltage candidates: 0x00 (Auto, only if supported), 0x02 (3.0V), 0x03 (1.8V), 0x01 (5.0V)
	var voltages []byte
	if (s.info.cls.Features & FeatureAutoVoltage) != 0 {
		voltages = append(voltages, 0x00)
	}
	voltages = append(voltages, 0x02, 0x03, 0x01)
	var lastErr error
	for _, v := range voltages {
		if v == 0x01 && (s.info.cls.VoltageSupp&0x01) == 0 {
			continue
		}
		if v == 0x02 && (s.info.cls.VoltageSupp&0x02) == 0 {
			continue
		}
		if v == 0x03 && (s.info.cls.VoltageSupp&0x04) == 0 {
			continue
		}
		cmd := BuildHeader(MsgPCtoRDRIccPowerOn, 0, s.slot, s.nextSeq(), v, 0, 0)
		resp, err := s.bulkExchange(cmd, 3000)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.ICCStatus() == ICCStatusAbsent && !(s.info.vid == VendorHSIC && s.info.pid == ProductHSIC) {
			return nil, hal.ErrNoCard
		}
		if resp.CommandStatus() == CmdStatusOK && len(resp.Data) >= 2 {
			return resp.Data, nil
		}
		lastErr = &CCIDError{Op: fmt.Sprintf("PowerOn(v=%d)", v), Status: resp.Status, ErrCode: resp.Error}
	}
	if lastErr != nil {
		return nil, lastErr
	}
	return nil, hal.ErrNoCard
}

func (s *usbCardSession) powerOnAndInit() error {
	s.cardInactive.Store(false)
	s.t1 = nil

	rawATR, err := s.sendPowerOn()
	if err != nil {
		return err
	}
	isHSIC := s.info.vid == VendorHSIC && s.info.pid == ProductHSIC
	parsed, err := ParseAndRepairATR(rawATR, true)
	if err != nil {
		return err
	}
	atrHexStr := strings.ToUpper(hex.EncodeToString(parsed.Raw))
	if parsed.RepairedTCK || isHSIC {
		s.backend.logger.Info("ATR parsed with userspace quirk handling",
			slog.String("reader", s.readerID),
			slog.Bool("repaired_tck", parsed.RepairedTCK),
			slog.String("atr", atrHexStr),
		)
	}
	s.atr = parsed.Raw
	s.atrHex.Store(atrHexStr)
	s.parsed = parsed
	s.proto = parsed.DefaultProto

	if err := s.configureParameters(); err != nil {
		return err
	}

	exchMode := s.info.cls.Features & FeatureExchangeMask
	if (exchMode == FeatureTPDU || exchMode == 0) && s.proto == 1 {
		s.t1 = NewT1Engine(s.parsed.IFSC, s.parsed.ChecksumCRC)
		if (s.info.cls.Features & FeatureAutoIFSD) != 0 {
			s.t1.SetAutoIFSD(true)
		}
	}
	s.epoch.Add(1)
	s.lastOKNano.Store(time.Now().UnixNano())
	s.cardPresent.Store(true)
	return nil
}

func (s *usbCardSession) configureParameters() error {
	exchMode := s.info.cls.Features & FeatureExchangeMask
	autoParamNeg := (s.info.cls.Features & FeatureAutoParamNeg) != 0
	autoPPS := (s.info.cls.Features & FeatureAutoPPS) != 0
	wantSafeSpeed := s.forceDefaultSpeed && !s.parsed.HasTA2

	ta1 := byte(0x11)
	if !wantSafeSpeed && s.parsed.HasTA1 {
		ta1 = s.parsed.TA1
	}

	// Send explicit ISO 7816-3 PPS only on TPDU readers that don't auto-negotiate or auto-PPS.
	if (exchMode == FeatureTPDU || exchMode == 0) && !autoParamNeg && !autoPPS && !s.parsed.HasTA2 && (ta1 != 0x11 || s.proto == 1) {
		pps := []byte{0xFF, byte(0x10 | (s.proto & 0x0F)), ta1, 0x00}
		pps[3] = pps[0] ^ pps[1] ^ pps[2]
		if resp, err := s.rawXfrBlock(pps, 0, 1500); err == nil && len(resp) >= 3 && resp[0] == 0xFF {
			if (resp[1]&0x10) == 0 || resp[2] != ta1 {
				ta1 = 0x11
			}
		} else {
			ta1 = 0x11
		}
	}

	if exchMode == FeatureTPDU || exchMode == 0 || !autoParamNeg || wantSafeSpeed {
		conv := byte(0x00)
		if len(s.atr) > 0 && s.atr[0] == 0x3F {
			conv = 0x02
		}
		sendSetParams := func(targetTA1 byte) (BulkResponse, error) {
			if s.proto == 1 {
				tccks := conv
				if s.parsed.ChecksumCRC {
					tccks |= 0x01
				}
				params := []byte{targetTA1, 0x10 | tccks, s.parsed.TC1, (s.parsed.BWI << 4) | s.parsed.CWI, 0x00, byte(s.parsed.IFSC), 0x00}
				pkt := BuildHeader(MsgPCtoRDRSetParameters, len(params), s.slot, s.nextSeq(), 0x01, 0, 0)
				copy(pkt[10:], params)
				return s.bulkExchange(pkt, 1500)
			}
			params := []byte{targetTA1, conv, s.parsed.TC1, s.parsed.TC2, 0x00}
			pkt := BuildHeader(MsgPCtoRDRSetParameters, len(params), s.slot, s.nextSeq(), 0x00, 0, 0)
			copy(pkt[10:], params)
			return s.bulkExchange(pkt, 1500)
		}

		resp, err := sendSetParams(ta1)
		if err != nil || resp.CommandStatus() != CmdStatusOK {
			if err == nil && resp.ICCStatus() == ICCStatusPresentInactive {
				_, _ = s.sendPowerOn()
			}
			if ta1 != 0x11 && !s.parsed.HasTA2 {
				if resp2, err2 := sendSetParams(0x11); err2 == nil && resp2.ICCStatus() == ICCStatusPresentInactive {
					_, _ = s.sendPowerOn()
				}
			} else if wantSafeSpeed && s.parsed.HasTA1 && s.parsed.TA1 != 0x11 {
				if resp2, err2 := sendSetParams(s.parsed.TA1); err2 == nil && resp2.ICCStatus() == ICCStatusPresentInactive {
					_, _ = s.sendPowerOn()
				}
			}
		}
	}
	return nil
}

func (s *usbCardSession) Transmit(_ context.Context, cmd []byte) ([]byte, byte, byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.transmitLocked(cmd)
}

// transmitLocked performs an APDU exchange while the caller already holds s.mu.
func (s *usbCardSession) transmitLocked(cmd []byte) ([]byte, byte, byte, error) {
	if s.closed || s.handle == nil {
		s.cardPresent.Store(false)
		return nil, 0, 0, hal.ErrNoCard
	}
	if len(cmd) < 4 {
		return nil, 0, 0, fmt.Errorf("ccid: APDU too short (%d bytes)", len(cmd))
	}

	if s.backend.apduTrace {
		s.backend.logger.Debug("APDU TX", slog.String("reader", s.readerID), slog.String("hex", strings.ToUpper(hex.EncodeToString(cmd))))
	}

	exchMode := s.info.cls.Features & FeatureExchangeMask
	var resp []byte
	var err error

	switch {
	case exchMode == FeatureShortAPDU || exchMode == FeatureExtAPDU:
		// APDU-level CCID reader: pass complete APDU directly in XfrBlock
		resp, err = s.apduXfrChained(cmd)
	case s.proto == 1 && s.t1 != nil:
		// TPDU-level reader with T=1 card (e.g. modern USIM / ESTKme eUICC)
		resp, err = s.t1.Exchange(cmd, func(tpdu []byte, bwi byte) ([]byte, error) {
			return s.rawXfrBlock(tpdu, bwi, s.backend.apduTimeout)
		})
	default:
		// TPDU-level reader with T=0 card
		resp, err = s.transmitT0TPDU(cmd)
	}

	if err != nil {
		return nil, 0, 0, err
	}
	if len(resp) < 2 {
		return nil, 0, 0, fmt.Errorf("ccid: card response shorter than 2 status bytes (%d)", len(resp))
	}

	sw1 := resp[len(resp)-2]
	sw2 := resp[len(resp)-1]
	data := resp[:len(resp)-2]

	if s.backend.apduTrace {
		s.backend.logger.Debug("APDU RX",
			slog.String("reader", s.readerID),
			slog.String("sw", fmt.Sprintf("%02X%02X", sw1, sw2)),
			slog.Int("len", len(data)),
		)
	}
	return data, sw1, sw2, nil
}

// transmitT0TPDU implements ISO 7816-3 T=0 procedure-byte & Case 1/2/3/4 TPDU state handling.
func (s *usbCardSession) transmitT0TPDU(apdu []byte) ([]byte, error) {
	// Normalize Case 1 (4-byte APDU) to 5 bytes with P3=0x00
	var tpdu []byte
	var trailingLe *byte
	if len(apdu) == 4 {
		tpdu = []byte{apdu[0], apdu[1], apdu[2], apdu[3], 0x00}
	} else if len(apdu) == 5 {
		// Case 2S
		tpdu = apdu
	} else {
		lc := int(apdu[4])
		if len(apdu) == 5+lc {
			// Case 3S
			tpdu = apdu
		} else if len(apdu) == 5+lc+1 {
			// Case 4S: strip Le for initial T=0 command; issue GET RESPONSE if 61xx returned
			tpdu = apdu[:5+lc]
			le := apdu[5+lc]
			trailingLe = &le
		} else {
			tpdu = apdu
		}
	}

	resp, err := s.rawXfrBlock(tpdu, 0, s.backend.apduTimeout)
	if err != nil {
		return nil, err
	}
	if len(resp) == 2 && resp[0] == 0x61 && trailingLe != nil {
		le := resp[1]
		if *trailingLe != 0 && *trailingLe < le {
			le = *trailingLe
		}
		getResp := []byte{apdu[0] & 0x0F, 0xC0, 0x00, 0x00, le}
		return s.rawXfrBlock(getResp, 0, s.backend.apduTimeout)
	}
	return resp, nil
}

func (s *usbCardSession) handleXfrStatus(op string, resp BulkResponse, wasInactive bool) error {
	if resp.CommandStatus() == CmdStatusOK {
		s.cardInactive.Store(false)
		s.cardPresent.Store(true)
		s.lastOKNano.Store(time.Now().UnixNano())
		return nil
	}
	if resp.ICCStatus() == ICCStatusAbsent && !(s.info.vid == VendorHSIC && s.info.pid == ProductHSIC) {
		s.cardPresent.Store(false)
		return hal.ErrNoCard
	}
	if resp.ICCStatus() == ICCStatusAbsent {
		s.cardPresent.Store(false)
	}
	if resp.ICCStatus() == ICCStatusPresentInactive {
		s.cardInactive.Store(true)
		s.cardPresent.Store(true)
	}
	if !s.parsed.HasTA2 && s.parsed.HasTA1 && s.parsed.TA1 != 0x11 {
		if resp.Error == ErrProcByteConflict || resp.Error == ErrXfrParity || resp.Error == ErrXfrOverrun || (resp.Error == ErrICCMute && !wasInactive) {
			s.forceDefaultSpeed = true
			s.backend.markSafeSpeed(s.readerID)
			s.backend.logger.Warn("CCID high-speed UART/protocol error detected, enabling safe ISO-7816 default speed (TA1=0x11) for reader",
				slog.String("reader", s.readerID),
				slog.String("status", fmt.Sprintf("0x%02X", resp.Status)),
				slog.String("err", fmt.Sprintf("0x%02X", resp.Error)),
			)
		}
	}
	return &CCIDError{Op: op, Status: resp.Status, ErrCode: resp.Error}
}

func (s *usbCardSession) apduXfrChained(apdu []byte) ([]byte, error) {
	wasInactive := s.cardInactive.Load()
	seq := s.nextSeq()
	pkt := BuildHeader(MsgPCtoRDRXfrBlock, len(apdu), s.slot, seq, 0, 0, 0)
	copy(pkt[10:], apdu)
	resp, err := s.bulkExchangeSeq(pkt, seq, s.backend.apduTimeout)
	if err != nil {
		return nil, err
	}
	if err := s.handleXfrStatus("XfrBlock", resp, wasInactive); err != nil {
		return nil, err
	}
	var full []byte
	full = append(full, resp.Data...)
	// Handle Extended APDU response chaining (wLevelParameter: 0x01/0x03 continues, 0x02 ends)
	for resp.Chain == 0x01 || resp.Chain == 0x03 {
		contInactive := s.cardInactive.Load()
		nextSeq := s.nextSeq()
		cont := BuildHeader(MsgPCtoRDRXfrBlock, 0, s.slot, nextSeq, 0, 0x10, 0x00)
		resp, err = s.bulkExchangeSeq(cont, nextSeq, s.backend.apduTimeout)
		if err != nil {
			return nil, err
		}
		if err := s.handleXfrStatus("XfrBlock", resp, contInactive); err != nil {
			return nil, err
		}
		full = append(full, resp.Data...)
	}
	return full, nil
}

func (s *usbCardSession) rawXfrBlock(payload []byte, bwi byte, timeoutMs int) ([]byte, error) {
	wasInactive := s.cardInactive.Load()
	seq := s.nextSeq()
	pkt := BuildHeader(MsgPCtoRDRXfrBlock, len(payload), s.slot, seq, bwi, 0, 0)
	copy(pkt[10:], payload)
	resp, err := s.bulkExchangeSeq(pkt, seq, timeoutMs)
	if err != nil {
		return nil, err
	}
	if err := s.handleXfrStatus("XfrBlock", resp, wasInactive); err != nil {
		return nil, err
	}
	return resp.Data, nil
}

func (s *usbCardSession) bulkExchange(outPkt []byte, timeoutMs int) (BulkResponse, error) {
	return s.bulkExchangeSeq(outPkt, outPkt[6], timeoutMs)
}

func (s *usbCardSession) bulkExchangeSeq(outPkt []byte, expectedSeq uint8, timeoutMs int) (BulkResponse, error) {
	var transferred C.int
	rc := C.libusb_bulk_transfer(
		s.handle,
		C.uchar(s.info.epOut),
		(*C.uchar)(unsafe.Pointer(&outPkt[0])),
		C.int(len(outPkt)),
		&transferred,
		C.uint(timeoutMs),
	)
	if rc != 0 {
		return BulkResponse{}, fmt.Errorf("ccid bulk_out(%s): %s", s.info.portPath, usbErrStr(rc))
	}

	bufSize := int(s.info.cls.MaxCCIDMsg)
	if bufSize < 1024 {
		bufSize = 1024
	}
	inBuf := make([]byte, bufSize)

	for {
		var rxLen C.int
		rc = C.libusb_bulk_transfer(
			s.handle,
			C.uchar(s.info.epIn),
			(*C.uchar)(unsafe.Pointer(&inBuf[0])),
			C.int(len(inBuf)),
			&rxLen,
			C.uint(timeoutMs),
		)
		if rc != 0 {
			return BulkResponse{}, fmt.Errorf("ccid bulk_in(%s): %s", s.info.portPath, usbErrStr(rc))
		}
		got := int(rxLen)
		if got < 10 {
			continue
		}
		expectedTotal := 10 + int(uint32(inBuf[1])|uint32(inBuf[2])<<8|uint32(inBuf[3])<<16|uint32(inBuf[4])<<24)
		raw := make([]byte, 0, max(got, expectedTotal))
		raw = append(raw, inBuf[:got]...)

		// Read remaining USB packets if response spans multiple USB maxPacket transfers
		for len(raw) < expectedTotal {
			rc = C.libusb_bulk_transfer(
				s.handle,
				C.uchar(s.info.epIn),
				(*C.uchar)(unsafe.Pointer(&inBuf[0])),
				C.int(len(inBuf)),
				&rxLen,
				C.uint(timeoutMs),
			)
			if rc != 0 {
				return BulkResponse{}, fmt.Errorf("ccid bulk_in continuation: %s", usbErrStr(rc))
			}
			raw = append(raw, inBuf[:int(rxLen)]...)
		}

		resp, err := ParseBulkResponse(raw)
		if err != nil {
			return BulkResponse{}, err
		}
		if resp.Seq != expectedSeq {
			continue
		}
		// Handle CCID Time Extension request (CommandStatus == 0x80): card needs more processing time (e.g. AKA crypto)
		if resp.CommandStatus() == CmdStatusTimeExtension {
			continue
		}
		return resp, nil
	}
}

func (s *usbCardSession) Disconnect() error {
	s.backend.mu.Lock()
	if s.backend.activeConns[s.readerID] == s {
		delete(s.backend.activeConns, s.readerID)
	}
	s.backend.mu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closeInternal()
}

func (s *usbCardSession) closeInternal() error {
	if s.closed {
		return nil
	}
	s.closed = true
	s.cardPresent.Store(false)
	if s.handle != nil {
		// Power off card cleanly
		offCmd := BuildHeader(MsgPCtoRDRIccPowerOff, 0, s.slot, s.nextSeq(), 0, 0, 0)
		_, _ = s.bulkExchange(offCmd, 500)
		C.libusb_release_interface(s.handle, C.int(s.info.ifNum))
		C.libusb_close(s.handle)
		s.handle = nil
	}
	if s.libCtx != nil {
		C.libusb_exit(s.libCtx)
		s.libCtx = nil
	}
	return nil
}

func getDevicePortPath(dev *C.libusb_device) string {
	bus := int(C.libusb_get_bus_number(dev))
	var ports [8]C.uint8_t
	n := int(C.libusb_get_port_numbers(dev, &ports[0], 8))
	if n <= 0 {
		addr := int(C.libusb_get_device_address(dev))
		return fmt.Sprintf("%d-dev%d", bus, addr)
	}
	parts := make([]string, n)
	for i := 0; i < n; i++ {
		parts[i] = fmt.Sprintf("%d", int(ports[i]))
	}
	return fmt.Sprintf("%d-%s", bus, strings.Join(parts, "."))
}

func readUSBProductName(dev *C.libusb_device, desc C.struct_libusb_device_descriptor, vid, pid uint16) string {
	var h *C.libusb_device_handle
	if C.libusb_open(dev, &h) == 0 {
		defer C.libusb_close(h)
		var mfg, prod string
		buf := make([]C.uchar, 128)
		if desc.iManufacturer > 0 {
			n := C.libusb_get_string_descriptor_ascii(h, desc.iManufacturer, &buf[0], 127)
			if n > 0 {
				mfg = strings.TrimSpace(C.GoStringN((*C.char)(unsafe.Pointer(&buf[0])), n))
			}
		}
		if desc.iProduct > 0 {
			n := C.libusb_get_string_descriptor_ascii(h, desc.iProduct, &buf[0], 127)
			if n > 0 {
				prod = strings.TrimSpace(C.GoStringN((*C.char)(unsafe.Pointer(&buf[0])), n))
			}
		}
		full := strings.TrimSpace(mfg + " " + prod)
		if full != "" {
			return full
		}
	}
	return fmt.Sprintf("USB CCID Reader (%04x:%04x)", vid, pid)
}

func usbErrStr(code C.int) string {
	cstr := C.libusb_strerror(code)
	if cstr == nil {
		return fmt.Sprintf("libusb error %d", int(code))
	}
	return C.GoString(cstr)
}
