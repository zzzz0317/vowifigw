package eapaka

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/binary"
	"errors"
	"fmt"
	"math/bits"

	"github.com/zzzz0317/vowifigw/internal/hal"
)

// EAP Codes & Types (RFC 3748 / RFC 4187)
const (
	EAPCodeRequest  = 1
	EAPCodeResponse = 2
	EAPCodeSuccess  = 3
	EAPCodeFailure  = 4

	EAPTypeIdentity = 1
	EAPTypeAKA      = 23

	// EAP-AKA Subtypes (RFC 4187 §11)
	SubtypeChallenge              = 1
	SubtypeAuthenticationReject   = 2
	SubtypeSynchronizationFailure = 4
	SubtypeIdentity               = 5
	SubtypeNotification           = 12
	SubtypeReauthentication       = 13
	SubtypeClientError            = 14

	// EAP-AKA Attributes (multiplied by 4 bytes)
	AT_RAND              = 1
	AT_AUTN              = 2
	AT_RES               = 3
	AT_AUTS              = 4
	AT_PADDING           = 6
	AT_NONCE_MT          = 7
	AT_PERMANENT_ID_REQ  = 10
	AT_MAC               = 11
	AT_NOTIFICATION      = 12
	AT_ANY_ID_REQ        = 13
	AT_IDENTITY          = 14
	AT_FULLAUTH_ID_REQ   = 17
	AT_COUNTER           = 19
	AT_COUNTER_TOO_SMALL = 20
	AT_NONCE_S           = 21
	AT_CLIENT_ERROR_CODE = 22
	AT_IV                = 129
	AT_ENCR_DATA         = 130
	AT_NEXT_PSEUDONYM    = 132
	AT_NEXT_REAUTH_ID    = 133
	AT_CHECKCODE         = 134
	AT_RESULT_IND        = 135
)

// Session processes EAP-AKA rounds during IKE_AUTH for one SIM card.
type Session struct {
	PermanentNAI string
	Auth         hal.Authenticator

	mk           []byte // 20-byte Master Key
	kEncr        []byte // 16-byte encryption key for AT_ENCR_DATA
	kAut         []byte // 16-byte HMAC-SHA1-128 key for AT_MAC
	msk          []byte // 64-byte Master Session Key (first 32 bytes used for IKEv2 AUTH)
	emsk         []byte // 64-byte Extended Master Session Key
	nextReauthID string
	completed    bool
}

func NewSession(permanentNAI string, auth hal.Authenticator) *Session {
	return &Session{
		PermanentNAI: permanentNAI,
		Auth:         auth,
	}
}

// MSK returns the 64-byte Master Session Key derived after a successful AKA-Challenge.
func (s *Session) MSK() []byte {
	return append([]byte(nil), s.msk...)
}

func (s *Session) NextReauthID() string {
	return s.nextReauthID
}

// Step processes an incoming EAP packet from the ePDG and returns:
//   - respEAP: outbound EAP Response payload to wrap in next IKE_AUTH (nil on EAP-Success/Failure)
//   - done: true when EAP-Success was received
//   - err: non-nil on EAP-Failure or authentication/MAC error
func (s *Session) Step(ctx context.Context, eapPkt []byte) (respEAP []byte, done bool, err error) {
	if len(eapPkt) < 4 {
		return nil, false, fmt.Errorf("eapaka: packet too short (%d bytes)", len(eapPkt))
	}
	code := eapPkt[0]
	identifier := eapPkt[1]
	pktLen := int(binary.BigEndian.Uint16(eapPkt[2:4]))
	if pktLen > len(eapPkt) || pktLen < 4 {
		return nil, false, fmt.Errorf("eapaka: invalid packet length %d (buf=%d)", pktLen, len(eapPkt))
	}
	eapPkt = eapPkt[:pktLen]

	switch code {
	case EAPCodeSuccess:
		if len(s.msk) < 32 {
			return nil, false, fmt.Errorf("eapaka: received EAP-Success without derived MSK")
		}
		s.completed = true
		return nil, true, nil

	case EAPCodeFailure:
		return nil, false, fmt.Errorf("eapaka: carrier AAA returned EAP-Failure")

	case EAPCodeRequest:
		if len(eapPkt) < 5 {
			return nil, false, fmt.Errorf("eapaka: EAP-Request missing type")
		}
		eapType := eapPkt[4]
		if eapType == EAPTypeIdentity {
			idBytes := []byte(s.PermanentNAI)
			out := make([]byte, 5+len(idBytes))
			out[0] = EAPCodeResponse
			out[1] = identifier
			binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
			out[4] = EAPTypeIdentity
			copy(out[5:], idBytes)
			return out, false, nil
		}
		if eapType != EAPTypeAKA {
			return nil, false, fmt.Errorf("eapaka: unsupported EAP type %d (expected 23 EAP-AKA)", eapType)
		}
		if len(eapPkt) < 8 {
			return nil, false, fmt.Errorf("eapaka: EAP-AKA header truncated")
		}
		subtype := eapPkt[5]
		attrs, perr := parseAttributes(eapPkt[8:])
		if perr != nil {
			return buildClientError(identifier, 0), false, nil
		}

		switch subtype {
		case SubtypeIdentity:
			resp, berr := s.handleIdentity(identifier, attrs)
			return resp, false, berr

		case SubtypeChallenge:
			resp, berr := s.handleChallenge(ctx, identifier, eapPkt, attrs)
			return resp, false, berr

		case SubtypeNotification:
			resp, berr := s.handleNotification(identifier, eapPkt, attrs)
			return resp, false, berr

		default:
			return buildClientError(identifier, 0), false, nil
		}

	default:
		return nil, false, fmt.Errorf("eapaka: unexpected EAP code %d", code)
	}
}

type rawAttr struct {
	Type  byte
	Value []byte // excludes 2-byte (Type, LenWords) header
}

func parseAttributes(buf []byte) ([]rawAttr, error) {
	var out []rawAttr
	for i := 0; i < len(buf); {
		if i+2 > len(buf) {
			return nil, fmt.Errorf("truncated attribute header")
		}
		aType := buf[i]
		aWords := int(buf[i+1])
		aBytes := aWords * 4
		if aWords == 0 || i+aBytes > len(buf) {
			return nil, fmt.Errorf("invalid attribute 0x%02X length %d", aType, aBytes)
		}
		out = append(out, rawAttr{
			Type:  aType,
			Value: buf[i+2 : i+aBytes],
		})
		i += aBytes
	}
	return out, nil
}

func findAttr(attrs []rawAttr, t byte) ([]byte, bool) {
	for _, a := range attrs {
		if a.Type == t {
			return a.Value, true
		}
	}
	return nil, false
}

func (s *Session) handleIdentity(identifier byte, _ []rawAttr) ([]byte, error) {
	// AT_IDENTITY: 2-byte actual length in bytes + identity UTF-8 + 0x00 padding to 4-byte multiple
	idBytes := []byte(s.PermanentNAI)
	actualLen := len(idBytes)
	totalAttrLen := 4 + ((actualLen + 3) & ^3)
	attr := make([]byte, totalAttrLen)
	attr[0] = AT_IDENTITY
	attr[1] = byte(totalAttrLen / 4)
	binary.BigEndian.PutUint16(attr[2:4], uint16(actualLen))
	copy(attr[4:], idBytes)

	return wrapAKAPacket(EAPCodeResponse, identifier, SubtypeIdentity, attr), nil
}

func (s *Session) handleChallenge(ctx context.Context, identifier byte, fullReq []byte, attrs []rawAttr) ([]byte, error) {
	randVal, ok1 := findAttr(attrs, AT_RAND)
	autnVal, ok2 := findAttr(attrs, AT_AUTN)
	macVal, ok3 := findAttr(attrs, AT_MAC)
	if !ok1 || !ok2 || !ok3 || len(randVal) < 18 || len(autnVal) < 18 || len(macVal) < 18 {
		return nil, fmt.Errorf("eapaka: missing or malformed RAND/AUTN/MAC attributes in Challenge")
	}
	// Skip 2-byte reserved field after Type+Len
	rand16 := randVal[2:18]
	autn16 := autnVal[2:18]
	rxMAC := macVal[2:18]

	akaRes, err := s.Auth.AuthenticateAKA(ctx, rand16, autn16)
	if err != nil {
		if errors.Is(err, hal.ErrAuthSyncFailure) && akaRes != nil && len(akaRes.AUTS) == 14 {
			// RFC 4187 §9.3: Return Synchronization-Failure with AT_AUTS (no reserved bytes!)
			autsAttr := make([]byte, 16)
			autsAttr[0] = AT_AUTS
			autsAttr[1] = 4 // 16 bytes
			copy(autsAttr[2:16], akaRes.AUTS)
			return wrapAKAPacket(EAPCodeResponse, identifier, SubtypeSynchronizationFailure, autsAttr), nil
		}
		return nil, fmt.Errorf("eapaka: USIM AUTHENTICATE failed: %w", err)
	}

	// Derive MK = SHA1(Identity | IK | CK) and expand via FIPS 186-2 PRF -> K_encr(16), K_aut(16), MSK(64), EMSK(64)
	s.mk, s.kEncr, s.kAut, s.msk, s.emsk = DeriveKeys(s.PermanentNAI, akaRes.IK, akaRes.CK)

	// Verify incoming AT_MAC (zeroing out the 16-byte MAC field in a copy of fullReq)
	if !VerifyPacketMAC(s.kAut, fullReq, rxMAC, nil) {
		return nil, fmt.Errorf("eapaka: ePDG Challenge AT_MAC verification failed")
	}

	// Optionally decrypt AT_IV + AT_ENCR_DATA to capture AT_NEXT_REAUTH_ID
	ivVal, hasIV := findAttr(attrs, AT_IV)
	encrVal, hasEncr := findAttr(attrs, AT_ENCR_DATA)
	if hasIV && hasEncr && len(ivVal) >= 18 && len(encrVal) >= 18 && len(encrVal[2:])%16 == 0 {
		if dec, derr := decryptAES128CBC(s.kEncr, ivVal[2:18], encrVal[2:]); derr == nil {
			if innerAttrs, ierr := parseAttributes(dec); ierr == nil {
				if reauthRaw, rok := findAttr(innerAttrs, AT_NEXT_REAUTH_ID); rok && len(reauthRaw) >= 2 {
					rLen := int(binary.BigEndian.Uint16(reauthRaw[0:2]))
					if 2+rLen <= len(reauthRaw) {
						s.nextReauthID = string(reauthRaw[2 : 2+rLen])
					}
				}
			}
		}
	}

	// Build EAP-Response/AKA-Challenge:
	// 1. AT_RES (Type=3, LenWords, 2-byte RES bit length, RES padded to 4B)
	resBitLen := len(akaRes.RES) * 8
	resAttrLen := 4 + ((len(akaRes.RES) + 3) & ^3)
	resAttr := make([]byte, resAttrLen)
	resAttr[0] = AT_RES
	resAttr[1] = byte(resAttrLen / 4)
	binary.BigEndian.PutUint16(resAttr[2:4], uint16(resBitLen))
	copy(resAttr[4:], akaRes.RES)

	var body bytes.Buffer
	body.Write(resAttr)

	// Echo AT_RESULT_IND if server advertised protected success indication
	if _, hasResInd := findAttr(attrs, AT_RESULT_IND); hasResInd {
		body.Write([]byte{AT_RESULT_IND, 1, 0, 0})
	}

	// 2. Append zeroed AT_MAC placeholder (20 bytes = 5 words)
	macOffsetInBody := body.Len()
	macPlaceholder := make([]byte, 20)
	macPlaceholder[0] = AT_MAC
	macPlaceholder[1] = 5
	body.Write(macPlaceholder)

	pkt := wrapAKAPacket(EAPCodeResponse, identifier, SubtypeChallenge, body.Bytes())
	// Compute HMAC-SHA1-128 over the full EAP packet (header = 8 bytes, AT_MAC value starts at 8 + macOffsetInBody + 4)
	macValuePos := 8 + macOffsetInBody + 4
	mac := ComputeMAC(s.kAut, pkt, nil)
	copy(pkt[macValuePos:macValuePos+16], mac)

	return pkt, nil
}

func (s *Session) handleNotification(identifier byte, fullReq []byte, attrs []rawAttr) ([]byte, error) {
	var body bytes.Buffer
	_, hasMAC := findAttr(attrs, AT_MAC)
	var macOffset int
	if hasMAC && len(s.kAut) == 16 {
		macOffset = body.Len()
		macPlaceholder := make([]byte, 20)
		macPlaceholder[0] = AT_MAC
		macPlaceholder[1] = 5
		body.Write(macPlaceholder)
	}
	pkt := wrapAKAPacket(EAPCodeResponse, identifier, SubtypeNotification, body.Bytes())
	if hasMAC && len(s.kAut) == 16 {
		_ = fullReq
		mac := ComputeMAC(s.kAut, pkt, nil)
		copy(pkt[8+macOffset+4:8+macOffset+20], mac)
	}
	return pkt, nil
}

func buildClientError(identifier byte, errCode uint16) []byte {
	attr := make([]byte, 4)
	attr[0] = AT_CLIENT_ERROR_CODE
	attr[1] = 1
	binary.BigEndian.PutUint16(attr[2:4], errCode)
	return wrapAKAPacket(EAPCodeResponse, identifier, SubtypeClientError, attr)
}

func wrapAKAPacket(code, identifier, subtype byte, attrBytes []byte) []byte {
	total := 8 + len(attrBytes)
	pkt := make([]byte, total)
	pkt[0] = code
	pkt[1] = identifier
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	pkt[4] = EAPTypeAKA
	pkt[5] = subtype
	// pkt[6:8] reserved = 0x0000
	copy(pkt[8:], attrBytes)
	return pkt
}

// ComputeMAC computes HMAC-SHA1-128 (first 16 bytes of HMAC-SHA1) over data || extra.
func ComputeMAC(kAut, pkt, extra []byte) []byte {
	mac := hmac.New(sha1.New, kAut)
	mac.Write(pkt)
	if len(extra) > 0 {
		mac.Write(extra)
	}
	sum := mac.Sum(nil)
	return sum[:16]
}

// VerifyPacketMAC locates AT_MAC inside a complete EAP-AKA packet, zeros its 16-byte MAC value on a copy, and verifies HMAC-SHA1-128.
func VerifyPacketMAC(kAut, fullPkt, expectedMAC, extra []byte) bool {
	if len(fullPkt) < 8 || len(kAut) != 16 || len(expectedMAC) != 16 {
		return false
	}
	cp := append([]byte(nil), fullPkt...)
	// Walk attributes starting at offset 8 to zero out AT_MAC value bytes
	found := false
	for i := 8; i+2 <= len(cp); {
		aType := cp[i]
		aBytes := int(cp[i+1]) * 4
		if aBytes <= 0 || i+aBytes > len(cp) {
			return false
		}
		if aType == AT_MAC && aBytes == 20 {
			for z := i + 4; z < i+20; z++ {
				cp[z] = 0
			}
			found = true
			break
		}
		i += aBytes
	}
	if !found {
		return false
	}
	got := ComputeMAC(kAut, cp, extra)
	return hmac.Equal(got, expectedMAC)
}

func decryptAES128CBC(key, iv, ciphertext []byte) ([]byte, error) {
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(ciphertext))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(out, ciphertext)
	return out, nil
}

// DeriveKeys implements RFC 4187 §7 & Appendix A (MK + FIPS 186-2 xkey SHA-1 PRF without final mod q):
//
//	MK = SHA1(Identity | IK | CK)
//	160 bytes of PRF output -> K_encr(16), K_aut(16), MSK(64), EMSK(64)
func DeriveKeys(identity string, ik, ck []byte) (mk, kEncr, kAut, msk, emsk []byte) {
	h := sha1.New()
	h.Write([]byte(identity))
	h.Write(ik)
	h.Write(ck)
	mk = h.Sum(nil) // 20 bytes

	prfOut := fips186PRF(mk, 160)
	kEncr = append([]byte(nil), prfOut[0:16]...)
	kAut = append([]byte(nil), prfOut[16:32]...)
	msk = append([]byte(nil), prfOut[32:96]...)
	emsk = append([]byte(nil), prfOut[96:160]...)
	return
}

// fips186PRF implements RFC 4187 Appendix A / FIPS 186-2 Change Notice 1 Pseudo-Random Number Generator
// using SHA-1 compression function G(t, c) with no modular reduction on x_j.
func fips186PRF(seed20 []byte, outBytes int) []byte {
	var xkey [20]byte
	copy(xkey[:], seed20)

	out := make([]byte, 0, outBytes+40)
	for len(out) < outBytes {
		for j := 0; j < 2; j++ {
			// XVAL = XKEY (since XSEED_j = 0), padded with zeros to 64 bytes
			var block [64]byte
			copy(block[0:20], xkey[:])
			w := sha1CompressNoPad(block[:])
			out = append(out, w[:]...)

			// XKEY = (1 + XKEY + w_j) mod 2^160
			addMod160(&xkey, &w)
		}
	}
	return out[:outBytes]
}

// sha1CompressNoPad evaluates the raw SHA-1 compression function G(t, c) on a single 64-byte block
// WITHOUT MD-strengthening (no 0x80 or bit-length trailer), per FIPS 186-2 Appendix 3.3 / RFC 4187.
func sha1CompressNoPad(block64 []byte) [20]byte {
	var w [80]uint32
	for i := 0; i < 16; i++ {
		w[i] = binary.BigEndian.Uint32(block64[i*4 : (i+1)*4])
	}
	for i := 16; i < 80; i++ {
		w[i] = bits.RotateLeft32(w[i-3]^w[i-8]^w[i-14]^w[i-16], 1)
	}

	var (
		h0 uint32 = 0x67452301
		h1 uint32 = 0xEFCDAB89
		h2 uint32 = 0x98BADCFE
		h3 uint32 = 0x10325476
		h4 uint32 = 0xC3D2E1F0
	)
	a, b, c, d, e := h0, h1, h2, h3, h4

	for i := 0; i < 80; i++ {
		var f, k uint32
		switch {
		case i < 20:
			f = (b & c) | ((^b) & d)
			k = 0x5A827999
		case i < 40:
			f = b ^ c ^ d
			k = 0x6ED9EBA1
		case i < 60:
			f = (b & c) | (b & d) | (c & d)
			k = 0x8F1BBCDC
		default:
			f = b ^ c ^ d
			k = 0xCA62C1D6
		}
		tmp := bits.RotateLeft32(a, 5) + f + e + k + w[i]
		e = d
		d = c
		c = bits.RotateLeft32(b, 30)
		b = a
		a = tmp
	}

	var res [20]byte
	binary.BigEndian.PutUint32(res[0:4], h0+a)
	binary.BigEndian.PutUint32(res[4:8], h1+b)
	binary.BigEndian.PutUint32(res[8:12], h2+c)
	binary.BigEndian.PutUint32(res[12:16], h3+d)
	binary.BigEndian.PutUint32(res[16:20], h4+e)
	return res
}

// addMod160 computes xkey = (xkey + w + 1) mod 2^160 in big-endian byte order.
func addMod160(xkey *[20]byte, w *[20]byte) {
	carry := uint16(1) // + 1
	for i := 19; i >= 0; i-- {
		sum := uint16(xkey[i]) + uint16(w[i]) + carry
		xkey[i] = byte(sum & 0xFF)
		carry = sum >> 8
	}
}
