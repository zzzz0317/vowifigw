package ccid

import (
	"encoding/binary"
	"fmt"
)

// USB Class & CCID Bulk Message Types (DWG Smart-Card USB Integrated Circuit(s) Card Devices v1.1)
const (
	USBClassSmartCard = 0x0B

	// Bulk-OUT (PC to Reader)
	MsgPCtoRDRIccPowerOn    = 0x62
	MsgPCtoRDRIccPowerOff   = 0x63
	MsgPCtoRDRGetSlotStatus = 0x65
	MsgPCtoRDRXfrBlock      = 0x6F
	MsgPCtoRDRGetParameters = 0x6C
	MsgPCtoRDRSetParameters = 0x61

	// Bulk-IN (Reader to PC)
	MsgRDRtoPCDataBlock  = 0x80
	MsgRDRtoPCSlotStatus = 0x81
	MsgRDRtoPCParameters = 0x82

	// dwFeatures flags in CCID class descriptor
	FeatureExchangeMask    = 0x00070000
	FeatureTPDU            = 0x00010000
	FeatureShortAPDU       = 0x00020000
	FeatureExtAPDU         = 0x00040000
	FeatureAutoParamConfig = 0x00000002
	FeatureAutoActivate    = 0x00000004
	FeatureAutoVoltage     = 0x00000008
	FeatureAutoClock       = 0x00000010
	FeatureAutoBaud        = 0x00000020
	FeatureAutoParamNeg    = 0x00000040
	FeatureAutoPPS         = 0x00000080
	FeatureAutoIFSD        = 0x00000400

	// CCID slot error codes (bError when CommandStatus == CmdStatusFailed)
	ErrCmdAborted       = 0xFF
	ErrICCMute          = 0xFE
	ErrXfrParity        = 0xFD
	ErrXfrOverrun       = 0xFC
	ErrHWError          = 0xFB
	ErrProcByteConflict = 0xF4
	ErrSlotBusy         = 0xE0

	// Known quirky reader VID:PIDs
	VendorHSIC  = 0x1D99
	ProductHSIC = 0x0016 // HSIC CCID-Reader: broken GetSlotStatus ("no card") & missing ATR TCK byte
)

// ICCStatus values from bStatus bits [0:1]
const (
	ICCStatusPresentActive   = 0x00
	ICCStatusPresentInactive = 0x01
	ICCStatusAbsent          = 0x02

	CmdStatusOK            = 0x00
	CmdStatusFailed        = 0x40
	CmdStatusTimeExtension = 0x80
)

// ClassDescriptor holds parsed attributes from the 54-byte USB CCID functional descriptor (0x21).
type ClassDescriptor struct {
	MaxSlotIndex uint8
	VoltageSupp  uint8 // bit0=5V, bit1=3V, bit2=1.8V
	Protocols    uint32
	Features     uint32
	MaxCCIDMsg   uint32
}

// ParseClassDescriptor parses a 54-byte USB CCID functional descriptor.
func ParseClassDescriptor(b []byte) (ClassDescriptor, bool) {
	// Search inside extra descriptors buffer for type 0x21 (CCID functional descriptor) of length >= 54
	for i := 0; i+2 <= len(b); {
		dLen := int(b[i])
		if dLen < 2 || i+dLen > len(b) {
			break
		}
		dType := b[i+1]
		if dType == 0x21 && dLen >= 54 {
			d := b[i : i+dLen]
			return ClassDescriptor{
				MaxSlotIndex: d[4],
				VoltageSupp:  d[5],
				Protocols:    binary.LittleEndian.Uint32(d[6:10]),
				Features:     binary.LittleEndian.Uint32(d[40:44]),
				MaxCCIDMsg:   binary.LittleEndian.Uint32(d[44:48]),
			}, true
		}
		i += dLen
	}
	return ClassDescriptor{
		MaxSlotIndex: 0,
		VoltageSupp:  0x07,
		Protocols:    0x03,
		Features:     FeatureTPDU,
		MaxCCIDMsg:   271,
	}, false
}

// BuildHeader constructs a 10-byte CCID Bulk-OUT message header.
func BuildHeader(msgType byte, payloadLen int, slot uint8, seq uint8, p0, p1, p2 byte) []byte {
	buf := make([]byte, 10+payloadLen)
	buf[0] = msgType
	binary.LittleEndian.PutUint32(buf[1:5], uint32(payloadLen))
	buf[5] = slot
	buf[6] = seq
	buf[7] = p0
	buf[8] = p1
	buf[9] = p2
	return buf
}

// BulkResponse represents a parsed 10-byte CCID Bulk-IN header + payload.
type BulkResponse struct {
	MsgType byte
	Length  uint32
	Slot    uint8
	Seq     uint8
	Status  byte
	Error   byte
	Chain   byte
	Data    []byte
}

func (r BulkResponse) ICCStatus() byte {
	return r.Status & 0x03
}

func (r BulkResponse) CommandStatus() byte {
	return r.Status & 0xC0
}

func ParseBulkResponse(raw []byte) (BulkResponse, error) {
	if len(raw) < 10 {
		return BulkResponse{}, fmt.Errorf("ccid: bulk-in packet too short (%d bytes)", len(raw))
	}
	pLen := binary.LittleEndian.Uint32(raw[1:5])
	data := raw[10:]
	if int(pLen) < len(data) {
		data = data[:pLen]
	}
	return BulkResponse{
		MsgType: raw[0],
		Length:  pLen,
		Slot:    raw[5],
		Seq:     raw[6],
		Status:  raw[7],
		Error:   raw[8],
		Chain:   raw[9],
		Data:    append([]byte(nil), data...),
	}, nil
}

// CCIDError represents a non-OK CCID Bulk-IN command status reported by the reader hardware.
type CCIDError struct {
	Op      string
	Status  byte
	ErrCode byte
}

func (e *CCIDError) Error() string {
	return fmt.Sprintf("ccid %s failed status=0x%02X err=0x%02X", e.Op, e.Status, e.ErrCode)
}

func (e *CCIDError) ICCStatus() byte {
	return e.Status & 0x03
}

// ParsedATR holds protocol parameters extracted from an ISO 7816-3 Answer-To-Reset.
type ParsedATR struct {
	Raw           []byte
	Protocols     int  // bitmask: bit 0 = T=0, bit 1 = T=1
	DefaultProto  int  // 0 for T=0, 1 for T=1
	TA1           byte // Fi/Di clock rate & baud conversion
	HasTA1        bool
	HasTA2        bool
	SpecificProto int
	SpecificNoPPS bool
	TC1           byte // Extra guard time
	TC2           byte // T=0 Waiting Time Integer (WI, default 10)
	IFSC          int  // T=1 Information Field Size for Card (default 32)
	BWI           byte // T=1 Block Waiting Time Integer (default 4)
	CWI           byte // T=1 Character Waiting Time Integer (default 13)
	ChecksumCRC   bool // T=1 EDC: false=LRC(1B), true=CRC(2B)
	RepairedTCK   bool // True if missing TCK byte was synthesized (HSIC 1d99:0016 quirk fix)
}

// ParseAndRepairATR parses an ISO 7816-3 ATR and automatically synthesizes a missing TCK checksum
// when reading from quirky firmware (such as HSIC 1d99:0016, replacing the old host libccid C patch!).
func ParseAndRepairATR(atr []byte, allowTCKRepair bool) (ParsedATR, error) {
	if len(atr) < 2 || (atr[0] != 0x3B && atr[0] != 0x3F) {
		return ParsedATR{}, fmt.Errorf("ccid: invalid ATR TS byte (len=%d)", len(atr))
	}
	res := ParsedATR{
		Raw:          append([]byte(nil), atr...),
		TA1:          0x11,
		TC2:          0x0A,
		IFSC:         32,
		BWI:          4,
		CWI:          13,
		DefaultProto: -1,
	}

	t0 := atr[1]
	histLen := int(t0 & 0x0F)
	y := int(t0 >> 4)
	pos := 2
	level := 1
	curProto := -1

	for y != 0 {
		var ta, tb, tc, td byte
		var hasTA, hasTB, hasTC, hasTD bool
		if y&0x01 != 0 {
			if pos >= len(atr) {
				return res, fmt.Errorf("ccid: truncated ATR at TA%d", level)
			}
			ta, hasTA = atr[pos], true
			pos++
		}
		if y&0x02 != 0 {
			if pos >= len(atr) {
				return res, fmt.Errorf("ccid: truncated ATR at TB%d", level)
			}
			tb, hasTB = atr[pos], true
			pos++
		}
		if y&0x04 != 0 {
			if pos >= len(atr) {
				return res, fmt.Errorf("ccid: truncated ATR at TC%d", level)
			}
			tc, hasTC = atr[pos], true
			pos++
		}
		if y&0x08 != 0 {
			if pos >= len(atr) {
				return res, fmt.Errorf("ccid: truncated ATR at TD%d", level)
			}
			td, hasTD = atr[pos], true
			pos++
		}

		if level == 1 {
			if hasTA {
				res.TA1 = ta
				res.HasTA1 = true
			}
			if hasTC {
				res.TC1 = tc
			}
		} else if level == 2 {
			if hasTA {
				res.HasTA2 = true
				res.SpecificProto = int(ta & 0x0F)
				res.SpecificNoPPS = (ta & 0x10) != 0
			}
			if curProto == 0 && hasTC && tc > 0 {
				res.TC2 = tc
			}
		} else if level >= 3 && curProto == 1 {
			if hasTA && ta >= 1 && ta <= 254 {
				res.IFSC = int(ta)
			}
			if hasTB {
				res.BWI = (tb >> 4) & 0x0F
				res.CWI = tb & 0x0F
			}
			if hasTC && (tc&0x01) != 0 {
				res.ChecksumCRC = true
			}
		}

		if hasTD {
			proto := int(td & 0x0F)
			if res.DefaultProto < 0 {
				res.DefaultProto = proto
			}
			res.Protocols |= (1 << proto)
			curProto = proto
			y = int(td >> 4)
			level++
		} else {
			y = 0
		}
	}

	if res.HasTA2 {
		res.DefaultProto = res.SpecificProto
		res.Protocols |= (1 << res.SpecificProto)
	}
	if res.DefaultProto < 0 {
		res.DefaultProto = 0
		res.Protocols |= 1
	}

	// Per ISO 7816-3: TCK is present if and only if any protocol T != 0 is indicated.
	needsTCK := (res.Protocols & ^1) != 0
	expectedWithoutTCK := pos + histLen

	if needsTCK {
		if len(atr) == expectedWithoutTCK && allowTCKRepair {
			// Synthesize missing TCK (XOR of T0 through last historical byte) - fixes HSIC 1d99:0016!
			var x byte
			for i := 1; i < len(atr); i++ {
				x ^= atr[i]
			}
			res.Raw = append(res.Raw, x)
			res.RepairedTCK = true
		}
	}

	return res, nil
}

// T1Engine implements ISO 7816-3 T=1 block framing (I-blocks, R-blocks, S-blocks with IFS/WTX/chaining)
// required for TPDU-level USB CCID readers (which constitute the majority of inexpensive SIM readers).
type T1Engine struct {
	nad      byte
	ns       byte // Send sequence number (0 or 1)
	nr       byte // Expected receive sequence number (0 or 1)
	ifsc     int
	ifsd     int
	useCRC   bool
	ifsReady bool
}

func NewT1Engine(ifsc int, useCRC bool) *T1Engine {
	if ifsc < 16 {
		ifsc = 32
	}
	if ifsc > 254 {
		ifsc = 254
	}
	return &T1Engine{
		ifsc:   ifsc,
		ifsd:   254,
		useCRC: useCRC,
	}
}

// SetAutoIFSD skips host-initiated S(IFS) negotiation when the CCID reader handles it automatically.
func (t *T1Engine) SetAutoIFSD(enabled bool) {
	t.ifsReady = enabled
}

// Exchange transmits a full APDU over T=1 using the provided block xfr callback.
func (t *T1Engine) Exchange(apdu []byte, xfr func(tpdu []byte, bwi byte) ([]byte, error)) ([]byte, error) {
	// Negotiate IFSD=254 once at start of T=1 session so the card doesn't fragment responses into 32B chunks
	if !t.ifsReady {
		t.ifsReady = true
		sIFSReq := t.buildBlock(0xC1, []byte{254}) // S(IFS request)
		if resp, err := xfr(sIFSReq, 0); err == nil {
			if pcb, inf, ok := t.parseBlock(resp); ok && pcb == 0xE1 && len(inf) == 1 {
				t.ifsd = int(inf[0])
			}
		}
	}

	// Send APDU in 1 or more chained I-blocks of max size t.ifsc
	offset := 0
	for {
		rem := len(apdu) - offset
		chunkLen := rem
		more := false
		if chunkLen > t.ifsc {
			chunkLen = t.ifsc
			more = true
		}
		var chunk []byte
		if chunkLen > 0 {
			chunk = apdu[offset : offset+chunkLen]
		}
		pcb := byte(0x00)
		if t.ns != 0 {
			pcb |= 0x40
		}
		if more {
			pcb |= 0x20 // M-bit (chaining)
		}

		txBlock := t.buildBlock(pcb, chunk)
		rxRaw, err := t.transceiveWithWTX(txBlock, xfr)
		if err != nil {
			return nil, err
		}
		rxPCB, rxINF, ok := t.parseBlock(rxRaw)
		if !ok {
			return nil, fmt.Errorf("ccid/t1: malformed block from card")
		}

		if more {
			// Expect R-block acknowledging next sequence number
			if (rxPCB & 0xC0) != 0x80 {
				return nil, fmt.Errorf("ccid/t1: expected R-block during TX chaining, got PCB=0x%02X", rxPCB)
			}
			t.ns ^= 1
			offset += chunkLen
			continue
		}

		// Last TX I-block sent -> flip ns and collect (potentially chained) RX I-blocks
		t.ns ^= 1
		var rxAPDU []byte
		curPCB, curINF := rxPCB, rxINF

		for {
			// Handle card S(IFS request) mid-stream if any
			if curPCB == 0xC1 && len(curINF) == 1 {
				t.ifsc = int(curINF[0])
				sResp := t.buildBlock(0xE1, curINF)
				rxRaw, err = t.transceiveWithWTX(sResp, xfr)
				if err != nil {
					return nil, err
				}
				curPCB, curINF, ok = t.parseBlock(rxRaw)
				if !ok {
					return nil, fmt.Errorf("ccid/t1: malformed block after S(IFS)")
				}
				continue
			}

			if (curPCB & 0x80) != 0 {
				return nil, fmt.Errorf("ccid/t1: unexpected non-I block PCB=0x%02X", curPCB)
			}
			rxAPDU = append(rxAPDU, curINF...)
			t.nr ^= 1

			if (curPCB & 0x20) == 0 {
				// Final I-block received!
				return rxAPDU, nil
			}

			// Card has more RX fragments -> send R(nr)
			rPCB := byte(0x80)
			if t.nr != 0 {
				rPCB |= 0x10
			}
			rBlock := t.buildBlock(rPCB, nil)
			rxRaw, err = t.transceiveWithWTX(rBlock, xfr)
			if err != nil {
				return nil, err
			}
			curPCB, curINF, ok = t.parseBlock(rxRaw)
			if !ok {
				return nil, fmt.Errorf("ccid/t1: malformed block during RX chaining")
			}
		}
	}
}

func (t *T1Engine) transceiveWithWTX(block []byte, xfr func([]byte, byte) ([]byte, error)) ([]byte, error) {
	cur := block
	bwi := byte(0)
	for attempts := 0; attempts < 32; attempts++ {
		rx, err := xfr(cur, bwi)
		if err != nil {
			return nil, err
		}
		pcb, inf, ok := t.parseBlock(rx)
		if !ok {
			return nil, fmt.Errorf("ccid/t1: invalid block checksum or length")
		}
		// S(WTX request) == 0xC3
		if pcb == 0xC3 && len(inf) == 1 {
			bwi = inf[0]
			cur = t.buildBlock(0xE3, inf) // S(WTX response)
			continue
		}
		return rx, nil
	}
	return nil, fmt.Errorf("ccid/t1: exceeded maximum WTX extensions")
}

func (t *T1Engine) buildBlock(pcb byte, inf []byte) []byte {
	edcLen := 1
	if t.useCRC {
		edcLen = 2
	}
	out := make([]byte, 3+len(inf)+edcLen)
	out[0] = t.nad
	out[1] = pcb
	out[2] = byte(len(inf))
	copy(out[3:], inf)
	if t.useCRC {
		crc := crc16CCITT(out[:3+len(inf)])
		out[3+len(inf)] = byte(crc >> 8)
		out[3+len(inf)+1] = byte(crc)
	} else {
		var lrc byte
		for i := 0; i < 3+len(inf); i++ {
			lrc ^= out[i]
		}
		out[3+len(inf)] = lrc
	}
	return out
}

func (t *T1Engine) parseBlock(raw []byte) (pcb byte, inf []byte, ok bool) {
	edcLen := 1
	if t.useCRC {
		edcLen = 2
	}
	if len(raw) < 3+edcLen {
		return 0, nil, false
	}
	l := int(raw[2])
	if len(raw) < 3+l+edcLen {
		return 0, nil, false
	}
	frame := raw[:3+l]
	if t.useCRC {
		got := (uint16(raw[3+l]) << 8) | uint16(raw[3+l+1])
		if crc16CCITT(frame) != got {
			return 0, nil, false
		}
	} else {
		var lrc byte
		for _, b := range frame {
			lrc ^= b
		}
		if lrc != raw[3+l] {
			return 0, nil, false
		}
	}
	return raw[1], append([]byte(nil), raw[3:3+l]...), true
}

func crc16CCITT(data []byte) uint16 {
	crc := uint16(0xFFFF)
	for _, b := range data {
		crc ^= uint16(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ 0x8408
			} else {
				crc >>= 1
			}
		}
	}
	return ^crc
}
