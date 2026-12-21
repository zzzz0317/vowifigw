package tpdu

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
	"time"
	"unicode/utf16"
)

// 3GPP TS 24.011 RP-MTI (Relay Layer Message Type Indicator, bits 0..2)
const (
	RPMTIDataMO  = 0x00 // UE -> Network RP-DATA
	RPMTIDataMT  = 0x01 // Network -> UE RP-DATA
	RPMTIAckMO   = 0x02 // UE -> Network RP-ACK
	RPMTIAckMT   = 0x03 // Network -> UE RP-ACK (Submit Report)
	RPMTIErrorMO = 0x04 // UE -> Network RP-ERROR
	RPMTIErrorMT = 0x05 // Network -> UE RP-ERROR (Submit Failure)
)

// RPCauseReason maps 3GPP TS 24.011 §8.2.5.4 cause codes to human-readable descriptions.
var RPCauseReason = map[byte]string{
	1:   "unassigned/unallocated number",
	8:   "operator determined barring",
	10:  "call barred",
	21:  "short message transfer rejected",
	22:  "memory capacity exceeded",
	27:  "destination out of order",
	28:  "unidentified subscriber",
	29:  "facility rejected",
	30:  "unknown subscriber",
	38:  "network out of order",
	41:  "temporary failure",
	42:  "congestion",
	47:  "resources unavailable",
	50:  "requested facility not subscribed",
	69:  "requested facility not implemented",
	81:  "invalid short message reference value",
	95:  "invalid message",
	96:  "invalid mandatory information",
	97:  "message type non-existent",
	111: "protocol error",
	127: "interworking, unspecified",
}

// InboundSMS represents a decoded 3GPP MT SMS (or one fragment of a concatenated long SMS).
type InboundSMS struct {
	RPMsgRef     byte
	Originating  string
	Timestamp    time.Time
	Text         string
	IsBinaryOTA  bool // True for SIM OTA data-download (TP-DCS 0xF6 / PID 0x7F) with no user text
	IsConcat     bool
	ConcatRef    int
	TotalParts   int
	PartNum      int
}

// SubmitReport represents an asynchronous Network->UE RP-ACK or RP-ERROR verdict for an outbound MO SMS.
type SubmitReport struct {
	RPMsgRef byte
	Success  bool
	Cause    byte
	Reason   string
}

// BuildRPACKMO encodes the 6-byte UE->Network `RP-ACK` confirming receipt of an inbound MT SMS
// (`02 <rp_ref> 41 02 00 00`, matching 3GPP TS 24.011 & sysmocom/pagecat wire format).
func BuildRPACKMO(rpRef byte) []byte {
	return []byte{RPMTIDataMO | RPMTIAckMO, rpRef, 0x41, 0x02, 0x00, 0x00}
}

// ParseRPMessage parses an incoming `application/vnd.3gpp.sms` payload into either an InboundSMS (RP-DATA) or a SubmitReport (RP-ACK / RP-ERROR).
func ParseRPMessage(raw []byte) (*InboundSMS, *SubmitReport, error) {
	if len(raw) < 2 {
		return nil, nil, fmt.Errorf("tpdu: RP message too short (%d bytes)", len(raw))
	}
	mti := raw[0] & 0x07
	rpRef := raw[1]

	switch mti {
	case RPMTIAckMT:
		return nil, &SubmitReport{
			RPMsgRef: rpRef,
			Success:  true,
		}, nil

	case RPMTIErrorMT:
		var cause byte
		if len(raw) >= 4 {
			cause = raw[3] & 0x7F
		}
		reason := RPCauseReason[cause]
		if reason == "" {
			reason = fmt.Sprintf("RP-ERROR cause %d", cause)
		}
		return nil, &SubmitReport{
			RPMsgRef: rpRef,
			Success:  false,
			Cause:    cause,
			Reason:   reason,
		}, nil

	case RPMTIDataMT:
		// RP-DATA (Network -> MS):
		// [0] MTI, [1] RP-Ref, [2] RP-Originator-Address len, [3..3+oaLen] OA, [3+oaLen] RP-Dest-Addr len (0), [4+oaLen] RP-User-Data len, [...] TPDU
		pos := 2
		if pos >= len(raw) {
			return nil, nil, fmt.Errorf("tpdu: truncated RP-OA")
		}
		oaLen := int(raw[pos])
		pos += 1 + oaLen
		if pos >= len(raw) {
			return nil, nil, fmt.Errorf("tpdu: truncated RP-DA")
		}
		daLen := int(raw[pos])
		pos += 1 + daLen
		if pos >= len(raw) {
			return nil, nil, fmt.Errorf("tpdu: truncated RP-User-Data length")
		}
		udLen := int(raw[pos])
		pos++
		if pos+udLen > len(raw) {
			udLen = len(raw) - pos
		}
		sms, err := DecodeSMSDeliverTPDU(rpRef, raw[pos:pos+udLen])
		return sms, nil, err

	default:
		return nil, nil, fmt.Errorf("tpdu: unsupported RP-MTI 0x%02X", mti)
	}
}

// DecodeSMSDeliverTPDU decodes a 3GPP TS 23.040 SMS-DELIVER TPDU (including UDH 8-bit & 16-bit concatenated SMS headers, GSM-7bit, 8-bit, and UCS-2).
func DecodeSMSDeliverTPDU(rpRef byte, tpdu []byte) (*InboundSMS, error) {
	if len(tpdu) < 12 {
		return nil, fmt.Errorf("tpdu: SMS-DELIVER too short (%d bytes)", len(tpdu))
	}
	firstOctet := tpdu[0]
	tpUDHI := (firstOctet & 0x40) != 0

	// TP-OA: [1] digit count (semi-octets!), [2] TON/NPI, [3..3+addrBytes] BCD
	oaDigits := int(tpdu[1])
	oaTON := tpdu[2]
	oaBytes := (oaDigits + 1) / 2
	pos := 3 + oaBytes
	if pos+10 > len(tpdu) {
		return nil, fmt.Errorf("tpdu: SMS-DELIVER truncated after TP-OA")
	}
	sender := decodeTPAddress(oaTON, tpdu[3:3+oaBytes], oaDigits)

	tpPID := tpdu[pos]
	tpDCS := tpdu[pos+1]
	scts := decodeSCTS(tpdu[pos+2 : pos+9])
	tpUDL := int(tpdu[pos+9])
	ud := tpdu[pos+10:]

	out := &InboundSMS{
		RPMsgRef:    rpRef,
		Originating: sender,
		Timestamp:   scts,
	}

	// Detect binary / SIM OTA data download (PID 0x7F or DCS class-2 8-bit 0xF6)
	alphabet := dcsAlphabet(tpDCS) // 0=GSM7, 1=8bit, 2=UCS2
	if tpPID == 0x7F || tpDCS == 0xF6 {
		out.IsBinaryOTA = true
		return out, nil
	}

	udhTotalBytes := 0
	if tpUDHI && len(ud) > 0 {
		udhl := int(ud[0])
		if 1+udhl <= len(ud) {
			udhTotalBytes = 1 + udhl
			parseUDHConcat(ud[1:1+udhl], out)
		}
	}

	switch alphabet {
	case 2: // UCS-2 (UTF-16BE)
		byteCount := min(tpUDL, len(ud))
		if udhTotalBytes > byteCount {
			return out, nil
		}
		textBytes := ud[udhTotalBytes:byteCount]
		out.Text = decodeUCS2BE(textBytes)

	case 1: // 8-bit data
		byteCount := min(tpUDL, len(ud))
		if udhTotalBytes <= byteCount {
			out.Text = string(ud[udhTotalBytes:byteCount])
		}

	default: // GSM 7-bit default alphabet (with septet padding after UDH!)
		skipSeptets := 0
		if udhTotalBytes > 0 {
			skipSeptets = (udhTotalBytes*8 + 6) / 7
		}
		if tpUDL > skipSeptets {
			out.Text = UnpackGSM7Bit(ud, tpUDL, skipSeptets)
		}
	}

	return out, nil
}

func parseUDHConcat(udh []byte, out *InboundSMS) {
	for i := 0; i+2 <= len(udh); {
		iei := udh[i]
		iel := int(udh[i+1])
		if i+2+iel > len(udh) {
			break
		}
		ied := udh[i+2 : i+2+iel]
		i += 2 + iel

		switch {
		case iei == 0x00 && len(ied) == 3: // Concatenated SMS, 8-bit reference number
			if ied[1] > 1 && ied[2] >= 1 && ied[2] <= ied[1] {
				out.IsConcat = true
				out.ConcatRef = int(ied[0])
				out.TotalParts = int(ied[1])
				out.PartNum = int(ied[2])
			}
		case iei == 0x08 && len(ied) == 4: // Concatenated SMS, 16-bit reference number
			if ied[2] > 1 && ied[3] >= 1 && ied[3] <= ied[2] {
				out.IsConcat = true
				out.ConcatRef = int(binary.BigEndian.Uint16(ied[0:2]))
				out.TotalParts = int(ied[2])
				out.PartNum = int(ied[3])
			}
		}
	}
}

// EncodeOutboundRPDATAMO splits an arbitrary UTF-8 message (short or multi-part long SMS, ASCII/GSM-7 or Unicode/CJK/Emoji UCS-2)
// into one or more ready-to-send 3GPP `RP-DATA (MO)` payloads!
func EncodeOutboundRPDATAMO(smscE164, destE164, text string, baseRPRef byte, concatRef uint8) ([][]byte, []byte, error) {
	useGSM7, septets := TryEncodeGSM7Septets(text)

	var tpduList [][]byte
	if useGSM7 {
		if len(septets) <= 160 {
			tpdu, err := buildSubmitTPDUGSM7(destE164, baseRPRef, nil, septets)
			if err != nil {
				return nil, nil, err
			}
			tpduList = append(tpduList, tpdu)
		} else {
			// Split into 153-septet chunks (6-byte UDH = 7 septets; 160 - 7 = 153; avoid splitting 0x1B escape across boundary!)
			chunks := splitGSM7SeptetsSafe(septets, 153)
			total := len(chunks)
			for idx, ch := range chunks {
				udh := []byte{0x05, 0x00, 0x03, concatRef, byte(total), byte(idx + 1)}
				tpdu, err := buildSubmitTPDUGSM7(destE164, baseRPRef+byte(idx), udh, ch)
				if err != nil {
					return nil, nil, err
				}
				tpduList = append(tpduList, tpdu)
			}
		}
	} else {
		// UCS-2 (UTF-16BE): single SMS up to 70 UTF-16 code units (140B); concatenated up to 67 code units (134B + 6B UDH = 140B)
		u16 := utf16.Encode([]rune(text))
		if len(u16) <= 70 {
			tpdu, err := buildSubmitTPDUUCS2(destE164, baseRPRef, nil, u16)
			if err != nil {
				return nil, nil, err
			}
			tpduList = append(tpduList, tpdu)
		} else {
			chunks := splitUTF16Safe(u16, 67)
			total := len(chunks)
			for idx, ch := range chunks {
				udh := []byte{0x05, 0x00, 0x03, concatRef, byte(total), byte(idx + 1)}
				tpdu, err := buildSubmitTPDUUCS2(destE164, baseRPRef+byte(idx), udh, ch)
				if err != nil {
					return nil, nil, err
				}
				tpduList = append(tpduList, tpdu)
			}
		}
	}

	smscBCD := encodeRPAddress(smscE164)
	rpPayloads := make([][]byte, 0, len(tpduList))
	rpRefs := make([]byte, 0, len(tpduList))

	for idx, tpdu := range tpduList {
		ref := baseRPRef + byte(idx)
		var rp bytes.Buffer
		rp.WriteByte(RPMTIDataMO)
		rp.WriteByte(ref)
		rp.WriteByte(0x00) // RP-Originator-Address empty for MO
		rp.WriteByte(byte(len(smscBCD)))
		rp.Write(smscBCD)
		rp.WriteByte(byte(len(tpdu)))
		rp.Write(tpdu)

		rpPayloads = append(rpPayloads, rp.Bytes())
		rpRefs = append(rpRefs, ref)
	}
	return rpPayloads, rpRefs, nil
}

func buildSubmitTPDUGSM7(dest string, tpMR byte, udh, septets []byte) ([]byte, error) {
	first := byte(0x01) // SMS-SUBMIT, no VP
	skipSeptets := 0
	if len(udh) > 0 {
		first |= 0x40 // TP-UDHI
		skipSeptets = (len(udh)*8 + 6) / 7
	}
	daBytes := encodeTPAddress(dest)
	udlSeptets := skipSeptets + len(septets)
	packed := PackGSM7Bit(udh, septets)

	var buf bytes.Buffer
	buf.WriteByte(first)
	buf.WriteByte(tpMR)
	buf.Write(daBytes)
	buf.WriteByte(0x00) // TP-PID
	buf.WriteByte(0x00) // TP-DCS = GSM 7-bit
	buf.WriteByte(byte(udlSeptets))
	buf.Write(packed)
	return buf.Bytes(), nil
}

func buildSubmitTPDUUCS2(dest string, tpMR byte, udh []byte, u16 []uint16) ([]byte, error) {
	first := byte(0x01)
	if len(udh) > 0 {
		first |= 0x40 // TP-UDHI
	}
	daBytes := encodeTPAddress(dest)
	textBytes := make([]byte, len(u16)*2)
	for i, v := range u16 {
		binary.BigEndian.PutUint16(textBytes[i*2:(i+1)*2], v)
	}
	udlBytes := len(udh) + len(textBytes)

	var buf bytes.Buffer
	buf.WriteByte(first)
	buf.WriteByte(tpMR)
	buf.Write(daBytes)
	buf.WriteByte(0x00) // TP-PID
	buf.WriteByte(0x08) // TP-DCS = UCS-2 (16-bit)
	buf.WriteByte(byte(udlBytes))
	buf.Write(udh)
	buf.Write(textBytes)
	return buf.Bytes(), nil
}

func splitGSM7SeptetsSafe(septets []byte, maxChunk int) [][]byte {
	var out [][]byte
	for i := 0; i < len(septets); {
		end := min(i+maxChunk, len(septets))
		// Do not leave a trailing 0x1B escape byte separated from its extension character
		if end < len(septets) && septets[end-1] == 0x1B {
			end--
		}
		out = append(out, septets[i:end])
		i = end
	}
	return out
}

func splitUTF16Safe(u16 []uint16, maxUnits int) [][]uint16 {
	var out [][]uint16
	for i := 0; i < len(u16); {
		end := min(i+maxUnits, len(u16))
		// Do not split a UTF-16 surrogate pair (high surrogate 0xD800..0xDBFF) across SMS parts!
		if end < len(u16) && u16[end-1] >= 0xD800 && u16[end-1] <= 0xDBFF {
			end--
		}
		out = append(out, u16[i:end])
		i = end
	}
	return out
}

// --- GSM 03.38 Default 7-Bit Alphabet & Extension Table ---

var gsm7DefaultTable = [128]rune{
	'@', '£', '$', '¥', 'è', 'é', 'ù', 'ì', 'ò', 'Ç', '\n', 'Ø', 'ø', '\r', 'Å', 'å',
	'Δ', '_', 'Φ', 'Γ', 'Λ', 'Ω', 'Π', 'Ψ', 'Σ', 'Θ', 'Ξ', 0x1B, 'Æ', 'æ', 'ß', 'É',
	' ', '!', '"', '#', '¤', '%', '&', '\'', '(', ')', '*', '+', ',', '-', '.', '/',
	'0', '1', '2', '3', '4', '5', '6', '7', '8', '9', ':', ';', '<', '=', '>', '?',
	'¡', 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O',
	'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z', 'Ä', 'Ö', 'Ñ', 'Ü', '§',
	'¿', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o',
	'p', 'q', 'r', 's', 't', 'u', 'v', 'w', 'x', 'y', 'z', 'ä', 'ö', 'ñ', 'ü', 'à',
}

var gsm7ExtTable = map[byte]rune{
	0x0A: '\f',
	0x14: '^',
	0x28: '{',
	0x29: '}',
	0x2F: '\\',
	0x3C: '[',
	0x3D: '~',
	0x3E: ']',
	0x40: '|',
	0x65: '€',
}

func TryEncodeGSM7Septets(text string) (bool, []byte) {
	revBase := make(map[rune]byte, 128)
	for idx, r := range gsm7DefaultTable {
		if idx != 0x1B {
			revBase[r] = byte(idx)
		}
	}
	revExt := make(map[rune]byte, len(gsm7ExtTable))
	for code, r := range gsm7ExtTable {
		revExt[r] = code
	}

	var out []byte
	for _, r := range text {
		if b, ok := revBase[r]; ok {
			out = append(out, b)
		} else if eb, eok := revExt[r]; eok {
			out = append(out, 0x1B, eb)
		} else {
			return false, nil
		}
	}
	return true, out
}

// PackGSM7Bit packs septets after an optional raw UDH byte prefix (handling bit-padding alignment after UDH).
func PackGSM7Bit(udh, septets []byte) []byte {
	skipSeptets := 0
	if len(udh) > 0 {
		skipSeptets = (len(udh)*8 + 6) / 7
	}
	totalSeptets := skipSeptets + len(septets)
	totalBytes := (totalSeptets*7 + 7) / 8
	out := make([]byte, totalBytes)
	if len(udh) > 0 {
		copy(out, udh)
	}

	for i, s := range septets {
		bitPos := (skipSeptets + i) * 7
		byteIdx := bitPos / 8
		bitOff := uint(bitPos % 8)
		out[byteIdx] |= (s & 0x7F) << bitOff
		if bitOff > 1 && byteIdx+1 < len(out) {
			out[byteIdx+1] |= (s & 0x7F) >> (8 - bitOff)
		}
	}
	return out
}

// UnpackGSM7Bit unpacks totalSeptets starting from startSeptet into a UTF-8 string.
func UnpackGSM7Bit(raw []byte, totalSeptets, startSeptet int) string {
	var sb strings.Builder
	escaped := false
	for i := startSeptet; i < totalSeptets; i++ {
		bitPos := i * 7
		byteIdx := bitPos / 8
		bitOff := uint(bitPos % 8)
		if byteIdx >= len(raw) {
			break
		}
		val := (raw[byteIdx] >> bitOff) & 0x7F
		if bitOff > 1 && byteIdx+1 < len(raw) {
			val |= (raw[byteIdx+1] << (8 - bitOff)) & 0x7F
		}
		val &= 0x7F

		if val == 0x1B && !escaped {
			escaped = true
			continue
		}
		if escaped {
			escaped = false
			if r, ok := gsm7ExtTable[val]; ok {
				sb.WriteRune(r)
			} else {
				sb.WriteRune(' ')
			}
			continue
		}
		sb.WriteRune(gsm7DefaultTable[val])
	}
	return sb.String()
}

func decodeUCS2BE(b []byte) string {
	n := len(b) / 2
	u16 := make([]uint16, n)
	for i := 0; i < n; i++ {
		u16[i] = binary.BigEndian.Uint16(b[i*2 : (i+1)*2])
	}
	return string(utf16.Decode(u16))
}

func dcsAlphabet(dcs byte) int {
	if (dcs & 0xC0) == 0x00 {
		return int((dcs >> 2) & 0x03)
	}
	if (dcs & 0xF0) == 0xF0 {
		if (dcs & 0x04) != 0 {
			return 1 // 8-bit
		}
		return 0
	}
	return 0
}

func encodeTPAddress(addr string) []byte {
	s := strings.TrimSpace(addr)
	ton := byte(0x81) // Unknown/National ISDN
	if strings.HasPrefix(s, "+") {
		ton = 0x91 // International E.164
		s = s[1:]
	}
	digits := digitsOnly(s)
	bcd := packSemiOctets(digits)
	out := make([]byte, 2+len(bcd))
	out[0] = byte(len(digits)) // TP-DA length is number of useful semi-octets (digits)!
	out[1] = ton
	copy(out[2:], bcd)
	return out
}

func encodeRPAddress(addr string) []byte {
	s := strings.TrimSpace(addr)
	ton := byte(0x81)
	if strings.HasPrefix(s, "+") {
		ton = 0x91
		s = s[1:]
	}
	digits := digitsOnly(s)
	bcd := packSemiOctets(digits)
	// Note: RP-DA length (unlike TP-DA!) is byte length of [TON + BCD bytes]!
	out := make([]byte, 1+len(bcd))
	out[0] = ton
	copy(out[1:], bcd)
	return out
}

func packSemiOctets(digits string) []byte {
	n := (len(digits) + 1) / 2
	out := make([]byte, n)
	for i := 0; i < n; i++ {
		lo := digits[i*2] - '0'
		hi := byte(0x0F)
		if i*2+1 < len(digits) {
			hi = digits[i*2+1] - '0'
		}
		out[i] = (hi << 4) | (lo & 0x0F)
	}
	return out
}

func decodeTPAddress(ton byte, bcd []byte, digitCount int) string {
	addrType := (ton >> 4) & 0x07
	if addrType == 0x05 {
		// Alphanumeric sender ID (7-bit GSM packed inside TP-OA, digitCount = semi-octets = 4-bit units)
		totalSeptets := (digitCount * 4) / 7
		return strings.TrimRight(UnpackGSM7Bit(bcd, totalSeptets, 0), "@ ")
	}
	var sb strings.Builder
	if addrType == 0x01 {
		sb.WriteByte('+')
	}
	const hexDigits = "0123456789*#abcF"
	read := 0
	for _, b := range bcd {
		if read < digitCount && (b&0x0F) != 0x0F {
			sb.WriteByte(hexDigits[b&0x0F])
			read++
		}
		if read < digitCount && ((b>>4)&0x0F) != 0x0F {
			sb.WriteByte(hexDigits[(b>>4)&0x0F])
			read++
		}
	}
	return sb.String()
}

func decodeSCTS(b []byte) time.Time {
	if len(b) < 7 {
		return time.Now().UTC()
	}
	unswap := func(v byte) int {
		return int(v&0x0F)*10 + int((v>>4)&0x0F)
	}
	yy := 2000 + unswap(b[0])
	mm := time.Month(unswap(b[1]))
	dd := unswap(b[2])
	hh := unswap(b[3])
	mi := unswap(b[4])
	ss := unswap(b[5])

	tzByte := b[6]
	neg := (tzByte & 0x08) != 0
	quarters := int(tzByte&0x07)*10 + int((tzByte>>4)&0x0F)
	offsetSec := quarters * 15 * 60
	if neg {
		offsetSec = -offsetSec
	}
	loc := time.FixedZone("SMSC", offsetSec)
	t := time.Date(yy, mm, dd, hh, mi, ss, 0, loc)
	if mm < 1 || mm > 12 || dd < 1 || dd > 31 {
		return time.Now().UTC()
	}
	return t.UTC()
}

func digitsOnly(s string) string {
	var sb strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			sb.WriteRune(r)
		}
	}
	return sb.String()
}
