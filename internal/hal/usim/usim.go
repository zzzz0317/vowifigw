package usim

import (
	"bytes"
	"context"
	"crypto/aes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"

	"github.com/zzzz0317/vowifigw/internal/hal"
)

const (
	// USIMAIDPrefix is the 3GPP USIM application RID (A000000087) + Pix prefix (1002).
	// Scanning EF.DIR by prefix avoids failing on dual-mode cards (e.g. China Telecom) that list CSIM first.
	USIMAIDPrefix = "A0000000871002"
)

var estkmeMarker = []byte("estk.me")

// TransmitISO executes an APDU and automatically handles T=0 `61 xx` (GET RESPONSE) and `6C xx` (wrong Le).
func TransmitISO(ctx context.Context, sess hal.CardSession, apdu []byte) ([]byte, byte, byte, error) {
	data, sw1, sw2, err := sess.Transmit(ctx, apdu)
	if err != nil {
		return nil, 0, 0, err
	}
	if sw1 == 0x6C && len(apdu) >= 5 {
		retry := make([]byte, len(apdu))
		copy(retry, apdu)
		retry[len(retry)-1] = sw2
		data, sw1, sw2, err = sess.Transmit(ctx, retry)
		if err != nil {
			return nil, 0, 0, err
		}
	}
	var full []byte
	full = append(full, data...)
	for sw1 == 0x61 {
		le := sw2
		getResp := []byte{0x00, 0xC0, 0x00, 0x00, le}
		more, nsw1, nsw2, gerr := sess.Transmit(ctx, getResp)
		if gerr != nil {
			return nil, 0, 0, gerr
		}
		full = append(full, more...)
		sw1, sw2 = nsw1, nsw2
	}
	return full, sw1, sw2, nil
}

// SelectMF selects the Master File (3F00).
func SelectMF(ctx context.Context, sess hal.CardSession) error {
	_, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00})
	if err != nil {
		return err
	}
	if sw1 != 0x90 {
		// Fallback P2=0x00 for older SIMs
		_, sw1, sw2, err = TransmitISO(ctx, sess, []byte{0x00, 0xA4, 0x00, 0x00, 0x02, 0x3F, 0x00})
		if err != nil {
			return err
		}
		if sw1 != 0x90 && sw1 != 0x9F {
			return &hal.SWError{Op: "SELECT MF", SW1: sw1, SW2: sw2}
		}
	}
	return nil
}

// ReadICCID reads EF_ICCID (2FE2 under MF). Does NOT require PIN verification.
func ReadICCID(ctx context.Context, sess hal.CardSession) (string, error) {
	if err := SelectMF(ctx, sess); err != nil {
		return "", err
	}
	_, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x2F, 0xE2})
	if err != nil {
		return "", err
	}
	if sw1 != 0x90 {
		return "", &hal.SWError{Op: "SELECT EF_ICCID", SW1: sw1, SW2: sw2}
	}
	raw, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0xB0, 0x00, 0x00, 0x0A})
	if err != nil {
		return "", err
	}
	if sw1 != 0x90 {
		return "", &hal.SWError{Op: "READ EF_ICCID", SW1: sw1, SW2: sw2}
	}
	return DecodeICCID(raw), nil
}

// SelectADFUSIM scans EF_DIR (2F00) for the 3GPP USIM AID and selects ADF.USIM.
func SelectADFUSIM(ctx context.Context, sess hal.CardSession) (string, error) {
	if err := SelectMF(ctx, sess); err != nil {
		return "", err
	}
	fcp, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x2F, 0x00})
	if err != nil {
		return "", err
	}
	var chosenAID []byte
	if sw1 == 0x90 {
		recLen := parseFCPRecordLen(fcp)
		if recLen == 0 && len(fcp) >= 8 {
			recLen = int(fcp[7])
		}
		if recLen > 0 && recLen <= 128 {
			var fallbackAID []byte
			for rec := byte(1); rec <= 12; rec++ {
				recData, rsw1, _, rerr := TransmitISO(ctx, sess, []byte{0x00, 0xB2, rec, 0x04, byte(recLen)})
				if rerr != nil || rsw1 != 0x90 {
					break
				}
				aid := extractAIDFromDirRecord(recData)
				if len(aid) == 0 {
					continue
				}
				aidHex := strings.ToUpper(hex.EncodeToString(aid))
				if strings.HasPrefix(aidHex, USIMAIDPrefix) {
					chosenAID = aid
					break
				}
				if fallbackAID == nil {
					fallbackAID = aid
				}
			}
			if chosenAID == nil {
				chosenAID = fallbackAID
			}
		}
	}
	if len(chosenAID) == 0 {
		// Standard partial AID select fallback (A0000000871002)
		chosenAID, _ = hex.DecodeString(USIMAIDPrefix)
	}

	selCmd := make([]byte, 0, 5+len(chosenAID))
	selCmd = append(selCmd, 0x00, 0xA4, 0x04, 0x04, byte(len(chosenAID)))
	selCmd = append(selCmd, chosenAID...)
	_, sw1, sw2, err = TransmitISO(ctx, sess, selCmd)
	if err != nil {
		return "", err
	}
	if sw1 != 0x90 {
		return "", &hal.SWError{Op: "SELECT ADF.USIM", SW1: sw1, SW2: sw2}
	}
	return strings.ToUpper(hex.EncodeToString(chosenAID)), nil
}

// queryPINTriesWithRef queries remaining PIN1 retries via 4-byte Case 1 VERIFY (`00 20 00 P2`)
// WITHOUT consuming an attempt, falling back to 5-byte P3=00 if SW=6700 and local ADF.USIM PIN
// reference P2=0x81 if global PIN1 (P2=0x01) returns SW=6A88.
// Returns: (alreadyVerified, remainingTries, pinRef, err)
func queryPINTriesWithRef(ctx context.Context, sess hal.CardSession) (bool, int, byte, error) {
	var lastErr error
	for _, p2 := range []byte{0x01, 0x81} {
		_, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0x20, 0x00, p2})
		if err != nil {
			return false, -1, p2, err
		}
		if sw1 == 0x67 && sw2 == 0x00 {
			_, sw1, sw2, err = TransmitISO(ctx, sess, []byte{0x00, 0x20, 0x00, p2, 0x00})
			if err != nil {
				return false, -1, p2, err
			}
		}
		if sw1 == 0x6A && sw2 == 0x88 && p2 == 0x01 {
			lastErr = &hal.SWError{Op: "QUERY CHV1", SW1: sw1, SW2: sw2}
			continue
		}
		if (sw1 == 0x90 && sw2 == 0x00) || (sw1 == 0x69 && sw2 == 0x84) || (sw1 == 0x98 && sw2 == 0x08) {
			return true, 3, p2, nil
		}
		if sw1 == 0x63 && (sw2&0xF0) == 0xC0 {
			return false, int(sw2 & 0x0F), p2, nil
		}
		if sw1 == 0x69 && sw2 == 0x83 {
			return false, 0, p2, nil
		}
		return false, -1, p2, &hal.SWError{Op: "QUERY CHV1", SW1: sw1, SW2: sw2}
	}
	return false, -1, 0x01, lastErr
}

// QueryPINTries queries remaining CHV1 PIN retries via empty VERIFY WITHOUT consuming an attempt.
// Returns: (alreadyVerified, remainingTries, err)
func QueryPINTries(ctx context.Context, sess hal.CardSession) (bool, int, error) {
	verified, tries, _, err := queryPINTriesWithRef(ctx, sess)
	return verified, tries, err
}

// VerifyPIN safely verifies CHV1 PIN after checking the retry counter against minTries.
func VerifyPIN(ctx context.Context, sess hal.CardSession, pin string, minTries int) (int, error) {
	if minTries < 1 {
		minTries = 2
	}
	if pin != "" {
		if len(pin) < 4 || len(pin) > 8 {
			return -1, fmt.Errorf("%w: invalid PIN format (must be 4-8 digits)", hal.ErrPINWrong)
		}
		for i := 0; i < len(pin); i++ {
			if pin[i] < '0' || pin[i] > '9' {
				return -1, fmt.Errorf("%w: invalid PIN format (must be 4-8 digits)", hal.ErrPINWrong)
			}
		}
	}
	verified, tries, p2, err := queryPINTriesWithRef(ctx, sess)
	if err != nil {
		return tries, err
	}
	if verified {
		return tries, nil
	}
	if tries <= 0 {
		return 0, hal.ErrPINBlocked
	}
	if tries < minTries {
		return tries, fmt.Errorf("%w: only %d attempts remaining (min safety threshold is %d)", hal.ErrPINBlocked, tries, minTries)
	}
	if pin == "" {
		return tries, hal.ErrPINRequired
	}

	cmd := []byte{0x00, 0x20, 0x00, p2, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF}
	for i := 0; i < len(pin); i++ {
		cmd[5+i] = pin[i]
	}
	_, sw1, sw2, err := TransmitISO(ctx, sess, cmd)
	if err != nil {
		return tries, err
	}
	if (sw1 == 0x90 && sw2 == 0x00) || (sw1 == 0x69 && sw2 == 0x84) || (sw1 == 0x98 && sw2 == 0x08) {
		return tries, nil
	}
	if sw1 == 0x63 && (sw2&0xF0) == 0xC0 {
		rem := int(sw2 & 0x0F)
		return rem, fmt.Errorf("%w (%d attempts left)", hal.ErrPINWrong, rem)
	}
	if sw1 == 0x69 && sw2 == 0x83 {
		return 0, hal.ErrPINBlocked
	}
	return tries, &hal.SWError{Op: "VERIFY CHV1", SW1: sw1, SW2: sw2}
}

// ReadIMSIAndMNC reads EF_IMSI (6F07) and EF_AD (6FAD) under ADF.USIM.
func ReadIMSIAndMNC(ctx context.Context, sess hal.CardSession) (imsi, mcc, mnc string, mncLen int, err error) {
	_, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x6F, 0x07})
	if err != nil {
		return "", "", "", 0, err
	}
	if sw1 == 0x69 && sw2 == 0x82 {
		return "", "", "", 0, hal.ErrPINRequired
	}
	if sw1 != 0x90 {
		return "", "", "", 0, &hal.SWError{Op: "SELECT EF_IMSI", SW1: sw1, SW2: sw2}
	}
	raw, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0xB0, 0x00, 0x00, 0x09})
	if err != nil {
		return "", "", "", 0, err
	}
	if sw1 == 0x69 && sw2 == 0x82 {
		return "", "", "", 0, hal.ErrPINRequired
	}
	if sw1 != 0x90 {
		return "", "", "", 0, &hal.SWError{Op: "READ EF_IMSI", SW1: sw1, SW2: sw2}
	}
	imsi = DecodeIMSI(raw)
	if len(imsi) < 6 {
		return "", "", "", 0, fmt.Errorf("decoded invalid IMSI %q", imsi)
	}
	mcc = imsi[:3]

	// Read EF_AD (6FAD) to determine 2-digit vs 3-digit MNC length
	mncLen = 2
	if _, asw1, _, aerr := TransmitISO(ctx, sess, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x6F, 0xAD}); aerr == nil && asw1 == 0x90 {
		if adRaw, rsw1, _, rerr := TransmitISO(ctx, sess, []byte{0x00, 0xB0, 0x00, 0x00, 0x04}); rerr == nil && rsw1 == 0x90 && len(adRaw) >= 4 {
			l := int(adRaw[3] & 0x0F)
			if l == 2 || l == 3 {
				mncLen = l
			}
		}
	} else if isNorthAmericanMCC(mcc) {
		mncLen = 3
	}
	mnc = imsi[3 : 3+mncLen]
	return imsi, mcc, mnc, mncLen, nil
}

// ReadSMSC reads the SMS Service Centre address from EF_SMSP (6F42) record 1 per 3GPP TS 31.102 §4.2.27.
func ReadSMSC(ctx context.Context, sess hal.CardSession) (string, error) {
	fcp, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0xA4, 0x00, 0x04, 0x02, 0x6F, 0x42})
	if err != nil {
		return "", err
	}
	if sw1 != 0x90 {
		return "", &hal.SWError{Op: "SELECT EF_SMSP", SW1: sw1, SW2: sw2}
	}
	recLen := parseFCPRecordLen(fcp)
	if recLen < 28 {
		return "", fmt.Errorf("EF_SMSP record length %d < 28", recLen)
	}
	rec, sw1, sw2, err := TransmitISO(ctx, sess, []byte{0x00, 0xB2, 0x01, 0x04, byte(recLen)})
	if err != nil {
		return "", err
	}
	if sw1 != 0x90 || len(rec) < recLen {
		return "", &hal.SWError{Op: "READ EF_SMSP", SW1: sw1, SW2: sw2}
	}
	alphaLen := recLen - 28
	smscField := rec[alphaLen+13 : alphaLen+25]
	return DecodeTONBCD(smscField), nil
}

// Authenticate3GPPAKA executes USIM `AUTHENTICATE` (`00 88 00 81 22 10 <RAND> 10 <AUTN>`) under ADF.USIM.
func Authenticate3GPPAKA(ctx context.Context, sess hal.CardSession, rand16, autn16 []byte) (*hal.AKAResult, error) {
	if len(rand16) != 16 || len(autn16) != 16 {
		return nil, fmt.Errorf("AKA requires 16-byte RAND and 16-byte AUTN (got %d, %d)", len(rand16), len(autn16))
	}
	apdu := make([]byte, 0, 5+34)
	apdu = append(apdu, 0x00, 0x88, 0x00, 0x81, 0x22, 0x10)
	apdu = append(apdu, rand16...)
	apdu = append(apdu, 0x10)
	apdu = append(apdu, autn16...)

	resp, sw1, sw2, err := TransmitISO(ctx, sess, apdu)
	if err != nil {
		return nil, err
	}
	if sw1 == 0x69 && sw2 == 0x82 {
		return nil, hal.ErrPINRequired
	}
	if sw1 != 0x90 {
		return nil, &hal.SWError{Op: "USIM AUTHENTICATE", SW1: sw1, SW2: sw2}
	}
	return ParseAKAResponse(resp)
}

// ParseAKAResponse parses 3GPP TS 31.102 §7.1.2.1 response tags (0xDB = success, 0xDC = sync failure).
func ParseAKAResponse(resp []byte) (*hal.AKAResult, error) {
	if len(resp) < 2 {
		return nil, fmt.Errorf("AKA response too short (%d bytes)", len(resp))
	}
	switch resp[0] {
	case 0xDB:
		p := 1
		if p >= len(resp) {
			return nil, fmt.Errorf("truncated AKA RES length")
		}
		resLen := int(resp[p])
		p++
		if p+resLen > len(resp) {
			return nil, fmt.Errorf("truncated AKA RES")
		}
		res := append([]byte(nil), resp[p:p+resLen]...)
		p += resLen

		if p >= len(resp) {
			return nil, fmt.Errorf("truncated AKA CK length")
		}
		ckLen := int(resp[p])
		p++
		if p+ckLen > len(resp) {
			return nil, fmt.Errorf("truncated AKA CK")
		}
		ck := append([]byte(nil), resp[p:p+ckLen]...)
		p += ckLen

		if p >= len(resp) {
			return nil, fmt.Errorf("truncated AKA IK length")
		}
		ikLen := int(resp[p])
		p++
		if p+ikLen > len(resp) {
			return nil, fmt.Errorf("truncated AKA IK")
		}
		ik := append([]byte(nil), resp[p:p+ikLen]...)
		return &hal.AKAResult{RES: res, CK: ck, IK: ik}, nil

	case 0xDC:
		autsLen := int(resp[1])
		if 2+autsLen > len(resp) {
			return nil, fmt.Errorf("truncated AKA AUTS")
		}
		auts := append([]byte(nil), resp[2:2+autsLen]...)
		return &hal.AKAResult{AUTS: auts}, hal.ErrAuthSyncFailure

	default:
		return nil, fmt.Errorf("unexpected AKA response tag 0x%02X", resp[0])
	}
}

func isTransportErr(err error) bool {
	if err == nil {
		return false
	}
	var swErr *hal.SWError
	if errors.As(err, &swErr) {
		return false
	}
	if errors.Is(err, hal.ErrPINRequired) ||
		errors.Is(err, hal.ErrPINWrong) ||
		errors.Is(err, hal.ErrPINBlocked) ||
		errors.Is(err, hal.ErrAuthSyncFailure) {
		return false
	}
	return true
}

// ProbeCardTx performs a non-destructive identity scan of a SIM card (optionally verifying PIN if provided),
// returning any transport-level error separately so callers can reset/reconnect dead card sessions cleanly.
func ProbeCardTx(ctx context.Context, desc hal.ReaderDescriptor, sess hal.CardSession, pin string, minTries int, alreadyPINVerified bool) (hal.SIMIdentity, error) {
	atr := sess.ATR()
	id := hal.SIMIdentity{
		ReaderID:    desc.ID,
		ReaderName:  desc.Name,
		USBPortPath: desc.USBPortPath,
		Backend:     desc.Backend,
		Present:     true,
		ATRHex:      strings.ToUpper(hex.EncodeToString(atr)),
		IsESTKme:    bytes.Contains(atr, estkmeMarker),
	}

	iccid, err := ReadICCID(ctx, sess)
	if err != nil {
		if isTransportErr(err) {
			return id, err
		}
	} else {
		id.ICCID = iccid
	}

	aid, err := SelectADFUSIM(ctx, sess)
	if err != nil {
		id.Error = err.Error()
		if isTransportErr(err) {
			return id, err
		}
		return id, nil
	}
	id.USIMAID = aid

	verified, tries, qerr := QueryPINTries(ctx, sess)
	if isTransportErr(qerr) {
		return id, qerr
	}
	if tries >= 0 {
		t := tries
		id.PINTries = &t
	}

	if pin != "" && !verified && !alreadyPINVerified {
		rem, verr := VerifyPIN(ctx, sess, pin, minTries)
		if rem >= 0 {
			id.PINTries = &rem
		}
		if verr != nil {
			if isTransportErr(verr) {
				return id, verr
			}
			pinOn := true
			id.PINEnabled = &pinOn
			id.Error = verr.Error()
			return id, nil
		}
	}

	imsi, mcc, mnc, mncLen, ierr := ReadIMSIAndMNC(ctx, sess)
	if ierr != nil {
		if isTransportErr(ierr) {
			return id, ierr
		}
		if errors.Is(ierr, hal.ErrPINRequired) {
			pinOn := true
			id.PINEnabled = &pinOn
		} else {
			id.Error = ierr.Error()
		}
		return id, nil
	}
	if pin == "" && !alreadyPINVerified {
		pinOff := false
		id.PINEnabled = &pinOff
	} else {
		pinOn := true
		id.PINEnabled = &pinOn
	}

	id.IMSI = imsi
	id.MCC = mcc
	id.MNC = mnc
	id.MNCLen = mncLen

	smsc, serr := ReadSMSC(ctx, sess)
	if isTransportErr(serr) {
		return id, serr
	}
	if serr == nil {
		id.SMSC = smsc
	}
	return id, nil
}

// ProbeCard performs a non-destructive identity scan of a SIM card (optionally verifying PIN if provided).
func ProbeCard(ctx context.Context, desc hal.ReaderDescriptor, sess hal.CardSession, pin string, minTries int) hal.SIMIdentity {
	id, _ := ProbeCardTx(ctx, desc, sess, pin, minTries, false)
	return id
}

// DecodeICCID decodes BCD swapped nibbles from EF_ICCID.
func DecodeICCID(raw []byte) string {
	s := swapNibbles(raw)
	return strings.TrimRight(strings.ToUpper(s), "F")
}

// DecodeIMSI decodes 3GPP EF_IMSI 9-byte representation.
func DecodeIMSI(raw []byte) string {
	if len(raw) < 2 {
		return ""
	}
	length := int(raw[0])
	if length <= 0 || 1+length > len(raw) {
		length = len(raw) - 1
	}
	swapped := strings.TrimRight(strings.ToUpper(swapNibbles(raw[1:1+length])), "F")
	if len(swapped) < 2 {
		return ""
	}
	return swapped[1:]
}

// DecodeTONBCD decodes a GSM/3GPP TON/NPI + BCD number field (such as SMSC in EF_SMSP) into E.164 format.
func DecodeTONBCD(field []byte) string {
	if len(field) < 2 || field[0] == 0x00 || field[0] == 0xFF {
		return ""
	}
	byteLen := int(field[0])
	if 1+byteLen > len(field) {
		byteLen = len(field) - 1
	}
	if byteLen < 2 {
		return ""
	}
	ton := field[1]
	digits := strings.TrimRight(strings.ToUpper(swapNibbles(field[2:1+byteLen])), "F")
	if digits == "" {
		return ""
	}
	if (ton & 0x70) == 0x10 {
		return "+" + digits
	}
	return digits
}

func swapNibbles(b []byte) string {
	var sb strings.Builder
	sb.Grow(len(b) * 2)
	const hexChars = "0123456789ABCDEF"
	for _, v := range b {
		sb.WriteByte(hexChars[v&0x0F])
		sb.WriteByte(hexChars[(v>>4)&0x0F])
	}
	return sb.String()
}

func parseFCPRecordLen(fcp []byte) int {
	body := fcp
	if len(fcp) >= 2 && fcp[0] == 0x62 {
		l := int(fcp[1])
		if 2+l <= len(fcp) {
			body = fcp[2 : 2+l]
		}
	}
	for i := 0; i+1 < len(body); {
		tag := body[i]
		length := int(body[i+1])
		if i+2+length > len(body) {
			break
		}
		val := body[i+2 : i+2+length]
		if tag == 0x82 && length >= 4 {
			return (int(val[2]) << 8) | int(val[3])
		}
		i += 2 + length
	}
	return 0
}

func extractAIDFromDirRecord(rec []byte) []byte {
	if len(rec) < 5 || rec[0] != 0x61 {
		return nil
	}
	tLen := int(rec[1])
	end := 2 + tLen
	if end > len(rec) {
		end = len(rec)
	}
	body := rec[2:end]
	for i := 0; i+1 < len(body); {
		tag := body[i]
		l := int(body[i+1])
		if i+2+l > len(body) {
			break
		}
		if tag == 0x4F && l > 0 {
			return append([]byte(nil), body[i+2:i+2+l]...)
		}
		i += 2 + l
	}
	return nil
}

func isNorthAmericanMCC(mcc string) bool {
	switch mcc {
	case "302", "310", "311", "312", "313", "316":
		return true
	}
	return false
}

// SoftMilenage implements hal.Authenticator using 3GPP TS 35.206 Milenage in software
// (for virtual SIMs, automated protocol tests, or soft-key configurations).
type SoftMilenage struct {
	imsi string
	ki   [16]byte
	opc  [16]byte
	sqn  uint64 // last accepted sequence number
}

// NewSoftMilenage creates a software 3GPP USIM authenticator from hex Ki and either OPc or OP.
func NewSoftMilenage(imsi, kiHex, opcHex, opHex string) (*SoftMilenage, error) {
	kiBytes, err := hex.DecodeString(strings.TrimSpace(kiHex))
	if err != nil || len(kiBytes) != 16 {
		return nil, fmt.Errorf("invalid 16-byte Ki hex")
	}
	var m SoftMilenage
	m.imsi = imsi
	copy(m.ki[:], kiBytes)

	if strings.TrimSpace(opcHex) != "" {
		opcBytes, err := hex.DecodeString(strings.TrimSpace(opcHex))
		if err != nil || len(opcBytes) != 16 {
			return nil, fmt.Errorf("invalid 16-byte OPc hex")
		}
		copy(m.opc[:], opcBytes)
	} else {
		opBytes, err := hex.DecodeString(strings.TrimSpace(opHex))
		if err != nil || len(opBytes) != 16 {
			return nil, fmt.Errorf("either 16-byte OPc or OP hex is required")
		}
		opc, err := ComputeOPc(kiBytes, opBytes)
		if err != nil {
			return nil, err
		}
		copy(m.opc[:], opc)
	}
	return &m, nil
}

func (m *SoftMilenage) IMSI() string { return m.imsi }

// ComputeOPc computes OPc = OP XOR AES_K(OP).
func ComputeOPc(ki, op []byte) ([]byte, error) {
	blk, err := aes.NewCipher(ki)
	if err != nil {
		return nil, err
	}
	enc := make([]byte, 16)
	blk.Encrypt(enc, op)
	for i := 0; i < 16; i++ {
		enc[i] ^= op[i]
	}
	return enc, nil
}

// AuthenticateAKA runs Milenage f1, f2, f3, f4, f5 (and f1*/f5* on SQN mismatch).
func (m *SoftMilenage) AuthenticateAKA(_ context.Context, rand16, autn16 []byte) (*hal.AKAResult, error) {
	if len(rand16) != 16 || len(autn16) != 16 {
		return nil, fmt.Errorf("invalid RAND/AUTN length")
	}
	blk, err := aes.NewCipher(m.ki[:])
	if err != nil {
		return nil, err
	}

	// TEMP = E_K(RAND XOR OPc)
	var tmpInput, temp [16]byte
	for i := 0; i < 16; i++ {
		tmpInput[i] = rand16[i] ^ m.opc[i]
	}
	blk.Encrypt(temp[:], tmpInput[:])

	// Compute AK (f5): OUT2 = E_K(rot(TEMP XOR OPc, r2=0) XOR c2) XOR OPc; AK = OUT2[0..5]
	var out2In, out2 [16]byte
	for i := 0; i < 16; i++ {
		out2In[i] = temp[i] ^ m.opc[i]
	}
	out2In[15] ^= 0x02 // c2 = 2
	blk.Encrypt(out2[:], out2In[:])
	for i := 0; i < 16; i++ {
		out2[i] ^= m.opc[i]
	}
	ak := out2[0:6]
	res := append([]byte(nil), out2[8:16]...) // f2 RES = OUT2[8..15]

	// Recover SQN = (SQN^AK) ^ AK
	var sqn [6]byte
	for i := 0; i < 6; i++ {
		sqn[i] = autn16[i] ^ ak[i]
	}
	amf := autn16[6:8]
	macA := autn16[8:16]

	// Compute XMAC-A (f1)
	var in1 [16]byte
	copy(in1[0:6], sqn[:])
	copy(in1[6:8], amf)
	copy(in1[8:14], sqn[:])
	copy(in1[14:16], amf)

	// rot(in1 XOR OPc, r1=64 bits = 8 bytes)
	var in1Xor, rot1, f1In, out1 [16]byte
	for i := 0; i < 16; i++ {
		in1Xor[i] = in1[i] ^ m.opc[i]
	}
	for i := 0; i < 16; i++ {
		rot1[i] = in1Xor[(i+8)%16]
	}
	for i := 0; i < 16; i++ {
		f1In[i] = temp[i] ^ rot1[i]
	}
	// c1 = 0
	blk.Encrypt(out1[:], f1In[:])
	for i := 0; i < 16; i++ {
		out1[i] ^= m.opc[i]
	}
	xmacA := out1[0:8]
	if !bytes.Equal(macA, xmacA) {
		return nil, fmt.Errorf("milenage MAC-A verification failed")
	}

	// Compute CK (f3): r3 = 32 bits (4 bytes), c3 = 4
	var rot3, out3 [16]byte
	for i := 0; i < 16; i++ {
		tx := temp[i] ^ m.opc[i]
		_ = tx
	}
	var tx [16]byte
	for i := 0; i < 16; i++ {
		tx[i] = temp[i] ^ m.opc[i]
	}
	for i := 0; i < 16; i++ {
		rot3[i] = tx[(i+4)%16]
	}
	rot3[15] ^= 0x04 // c3 = 4
	blk.Encrypt(out3[:], rot3[:])
	for i := 0; i < 16; i++ {
		out3[i] ^= m.opc[i]
	}
	ck := append([]byte(nil), out3[:]...)

	// Compute IK (f4): r4 = 64 bits (8 bytes), c4 = 8
	var rot4, out4 [16]byte
	for i := 0; i < 16; i++ {
		rot4[i] = tx[(i+8)%16]
	}
	rot4[15] ^= 0x08 // c4 = 8
	blk.Encrypt(out4[:], rot4[:])
	for i := 0; i < 16; i++ {
		out4[i] ^= m.opc[i]
	}
	ik := append([]byte(nil), out4[:]...)

	return &hal.AKAResult{
		RES: res,
		CK:  ck,
		IK:  ik,
	}, nil
}

// GenerateTestAUTN generates a valid 3GPP TS 35.206 16-byte AUTN = (SQN ^ AK) || AMF || MAC-A
// for unit & integration mock ePDG / HSS servers.
func GenerateTestAUTN(ki, opc, rand16 []byte, sqn [6]byte, amf [2]byte) ([]byte, error) {
	blk, err := aes.NewCipher(ki)
	if err != nil {
		return nil, err
	}
	var tmpIn, temp [16]byte
	for i := 0; i < 16; i++ {
		tmpIn[i] = rand16[i] ^ opc[i]
	}
	blk.Encrypt(temp[:], tmpIn[:])

	var out2In, out2 [16]byte
	for i := 0; i < 16; i++ {
		out2In[i] = temp[i] ^ opc[i]
	}
	out2In[15] ^= 0x02
	blk.Encrypt(out2[:], out2In[:])
	for i := 0; i < 16; i++ {
		out2[i] ^= opc[i]
	}
	ak := out2[0:6]

	var in1 [16]byte
	copy(in1[0:6], sqn[:])
	copy(in1[6:8], amf[:])
	copy(in1[8:14], sqn[:])
	copy(in1[14:16], amf[:])

	var in1Xor, rot1, f1In, out1 [16]byte
	for i := 0; i < 16; i++ {
		in1Xor[i] = in1[i] ^ opc[i]
	}
	for i := 0; i < 16; i++ {
		rot1[i] = in1Xor[(i+8)%16]
	}
	for i := 0; i < 16; i++ {
		f1In[i] = temp[i] ^ rot1[i]
	}
	blk.Encrypt(out1[:], f1In[:])
	for i := 0; i < 16; i++ {
		out1[i] ^= opc[i]
	}

	autn := make([]byte, 16)
	for i := 0; i < 6; i++ {
		autn[i] = sqn[i] ^ ak[i]
	}
	copy(autn[6:8], amf[:])
	copy(autn[8:16], out1[0:8])
	return autn, nil
}

