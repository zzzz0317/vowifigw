package esp

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"sync"
	"sync/atomic"
)

// IKEv2 / ESP Transform IDs (RFC 7296)
const (
	EncrAESCBC     = 12
	IntegHMACSHA1  = 2  // AUTH_HMAC_SHA1_96 (12-byte ICV)
	IntegHMACSHA256 = 12 // AUTH_HMAC_SHA2_256_128 (16-byte ICV)
)

// ChildSA represents one unidirectional ESP Security Association (either Outbound or Inbound).
type ChildSA struct {
	SPI      uint32
	EncrID   uint16
	IntegID  uint16
	EncrKey  []byte
	IntegKey []byte

	seq      atomic.Uint32
	replayMu sync.Mutex
	maxSeq   uint32
	bitmap   uint64
}

func (sa *ChildSA) icvLen() int {
	switch sa.IntegID {
	case IntegHMACSHA256:
		return 16
	case IntegHMACSHA1:
		return 12
	default:
		return 12
	}
}

func (sa *ChildSA) newMAC() hash.Hash {
	switch sa.IntegID {
	case IntegHMACSHA256:
		return hmac.New(sha256.New, sa.IntegKey)
	default:
		return hmac.New(sha1.New, sa.IntegKey)
	}
}

// Encapsulate encrypts an inner IPv4 or IPv6 packet into an RFC 4303 ESP Tunnel-Mode packet.
// (Note: UDP NAT-T port 4500 does NOT prepend the 4-byte non-ESP zero marker to ESP packets!)
func (sa *ChildSA) Encapsulate(innerIP []byte) ([]byte, error) {
	if len(innerIP) < 20 {
		return nil, fmt.Errorf("esp: inner IP packet too short (%d bytes)", len(innerIP))
	}
	version := innerIP[0] >> 4
	var nextHdr byte
	switch version {
	case 4:
		nextHdr = 4 // IP-in-IP (IPv4)
	case 6:
		nextHdr = 41 // IPv6
	default:
		return nil, fmt.Errorf("esp: unknown inner IP version %d", version)
	}

	blk, err := aes.NewCipher(sa.EncrKey)
	if err != nil {
		return nil, err
	}

	// ESP Plaintext = InnerIP || Padding(1,2,3...) || PadLen(1B) || NextHeader(1B), aligned to 16 bytes
	padNeeded := (16 - ((len(innerIP) + 2) % 16)) % 16
	plainLen := len(innerIP) + padNeeded + 2
	icvSize := sa.icvLen()

	// Total ESP = SPI(4) + Seq(4) + IV(16) + Ciphertext(plainLen) + ICV(icvSize)
	out := make([]byte, 8+16+plainLen+icvSize)
	seqNum := sa.seq.Add(1)
	binary.BigEndian.PutUint32(out[0:4], sa.SPI)
	binary.BigEndian.PutUint32(out[4:8], seqNum)

	iv := out[8:24]
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}

	plain := out[24 : 24+plainLen]
	copy(plain, innerIP)
	for i := 0; i < padNeeded; i++ {
		plain[len(innerIP)+i] = byte(i + 1)
	}
	plain[len(innerIP)+padNeeded] = byte(padNeeded)
	plain[len(innerIP)+padNeeded+1] = nextHdr

	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(plain, plain)

	mac := sa.newMAC()
	mac.Write(out[:24+plainLen])
	sum := mac.Sum(nil)
	copy(out[24+plainLen:], sum[:icvSize])

	return out, nil
}

// Decapsulate authenticates, anti-replay checks, and decrypts an incoming RFC 4303 ESP packet.
func (sa *ChildSA) Decapsulate(espPkt []byte) (innerIP []byte, nextHdr byte, err error) {
	icvSize := sa.icvLen()
	if len(espPkt) < 8+16+16+icvSize {
		return nil, 0, fmt.Errorf("esp: packet too short (%d bytes)", len(espPkt))
	}
	spi := binary.BigEndian.Uint32(espPkt[0:4])
	if spi != sa.SPI {
		return nil, 0, fmt.Errorf("esp: SPI mismatch got 0x%08x want 0x%08x", spi, sa.SPI)
	}
	seqNum := binary.BigEndian.Uint32(espPkt[4:8])

	bodyEnd := len(espPkt) - icvSize
	cipherLen := bodyEnd - 24
	if cipherLen <= 0 || cipherLen%16 != 0 {
		return nil, 0, fmt.Errorf("esp: ciphertext not AES block aligned (%d)", cipherLen)
	}

	// 1. Verify HMAC ICV
	mac := sa.newMAC()
	mac.Write(espPkt[:bodyEnd])
	expectedICV := mac.Sum(nil)[:icvSize]
	if !hmac.Equal(expectedICV, espPkt[bodyEnd:]) {
		return nil, 0, fmt.Errorf("esp: ICV integrity verification failed")
	}

	// 2. 64-packet sliding anti-replay window
	if !sa.checkAndAdvanceWindow(seqNum) {
		return nil, 0, fmt.Errorf("esp: anti-replay rejected seq=%d", seqNum)
	}

	// 3. Decrypt AES-CBC
	blk, err := aes.NewCipher(sa.EncrKey)
	if err != nil {
		return nil, 0, err
	}
	iv := espPkt[8:24]
	plain := make([]byte, cipherLen)
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, espPkt[24:bodyEnd])

	padLen := int(plain[len(plain)-2])
	nextHdr = plain[len(plain)-1]
	if padLen+2 > len(plain) {
		return nil, 0, fmt.Errorf("esp: invalid pad length %d", padLen)
	}
	inner := plain[:len(plain)-2-padLen]
	// RFC 4303 §2.6: Strip any optional TFC (Traffic Flow Confidentiality) trailing bytes beyond the inner IP header's Total/Payload Length!
	if len(inner) >= 20 {
		ver := inner[0] >> 4
		if ver == 4 {
			totLen := int(binary.BigEndian.Uint16(inner[2:4]))
			if totLen >= 20 && totLen < len(inner) {
				inner = inner[:totLen]
			}
		} else if ver == 6 && len(inner) >= 40 {
			payLen := int(binary.BigEndian.Uint16(inner[4:6]))
			if 40+payLen < len(inner) {
				inner = inner[:40+payLen]
			}
		}
	}
	return inner, nextHdr, nil
}

func (sa *ChildSA) checkAndAdvanceWindow(seq uint32) bool {
	if seq == 0 {
		return false
	}
	sa.replayMu.Lock()
	defer sa.replayMu.Unlock()

	if seq > sa.maxSeq {
		diff := seq - sa.maxSeq
		if diff >= 64 {
			sa.bitmap = 1
		} else {
			sa.bitmap = (sa.bitmap << diff) | 1
		}
		sa.maxSeq = seq
		return true
	}
	diff := sa.maxSeq - seq
	if diff >= 64 {
		return false
	}
	mask := uint64(1) << diff
	if (sa.bitmap & mask) != 0 {
		return false
	}
	sa.bitmap |= mask
	return true
}

// FragmentInnerIP splits an oversized inner IPv4 (RFC 791) or IPv6 (RFC 8200 Fragment Header) packet
// into complete inner IP packets <= maxInnerMTU so outer ESP UDP datagrams never suffer path IP fragmentation!
func FragmentInnerIP(pkt []byte, maxInnerMTU int, fragID uint32) [][]byte {
	if len(pkt) <= maxInnerMTU || len(pkt) < 20 || maxInnerMTU < 576 {
		return [][]byte{pkt}
	}
	ver := pkt[0] >> 4
	if ver == 4 {
		return fragmentIPv4(pkt, maxInnerMTU, uint16(fragID))
	}
	if ver == 6 && len(pkt) >= 40 {
		return fragmentIPv6(pkt, maxInnerMTU, fragID)
	}
	return [][]byte{pkt}
}

func fragmentIPv4(pkt []byte, maxMTU int, fallbackID uint16) [][]byte {
	ihl := int(pkt[0]&0x0F) * 4
	if ihl < 20 || len(pkt) <= ihl {
		return [][]byte{pkt}
	}
	payload := pkt[ihl:]
	maxChunk := ((maxMTU - ihl) / 8) * 8
	if maxChunk <= 0 {
		return [][]byte{pkt}
	}

	origID := binary.BigEndian.Uint16(pkt[4:6])
	if origID == 0 {
		origID = fallbackID
	}
	origFlagsOff := binary.BigEndian.Uint16(pkt[6:8])
	origMF := (origFlagsOff & 0x2000) != 0
	baseOffset := int(origFlagsOff&0x1FFF) * 8

	var frags [][]byte
	for off := 0; off < len(payload); off += maxChunk {
		end := off + maxChunk
		more := true
		if end >= len(payload) {
			end = len(payload)
			more = origMF
		}
		chunk := payload[off:end]
		f := make([]byte, ihl+len(chunk))
		copy(f[:ihl], pkt[:ihl])
		copy(f[ihl:], chunk)

		binary.BigEndian.PutUint16(f[2:4], uint16(len(f)))
		binary.BigEndian.PutUint16(f[4:6], origID)
		flagsOff := uint16((baseOffset + off) / 8)
		if more {
			flagsOff |= 0x2000 // MF bit; clear DF bit so inner stack accepts it
		}
		binary.BigEndian.PutUint16(f[6:8], flagsOff)
		// Recompute IPv4 header checksum
		f[10], f[11] = 0, 0
		csum := ipv4Checksum(f[:ihl])
		binary.BigEndian.PutUint16(f[10:12], csum)
		frags = append(frags, f)
	}
	return frags
}

func fragmentIPv6(pkt []byte, maxMTU int, ident uint32) [][]byte {
	const hdrLen = 40
	const fragExtLen = 8
	payload := pkt[hdrLen:]
	maxChunk := ((maxMTU - hdrLen - fragExtLen) / 8) * 8
	if maxChunk <= 0 {
		return [][]byte{pkt}
	}
	origNextHdr := pkt[6]
	var frags [][]byte
	for off := 0; off < len(payload); off += maxChunk {
		end := off + maxChunk
		more := true
		if end >= len(payload) {
			end = len(payload)
			more = false
		}
		chunk := payload[off:end]
		f := make([]byte, hdrLen+fragExtLen+len(chunk))
		copy(f[:hdrLen], pkt[:hdrLen])
		binary.BigEndian.PutUint16(f[4:6], uint16(fragExtLen+len(chunk)))
		f[6] = 44 // Next Header = IPv6 Fragment Header

		// RFC 8200 §4.5 Fragment Header
		f[40] = origNextHdr
		f[41] = 0
		offM := uint16(off) & 0xFFF8
		if more {
			offM |= 0x0001
		}
		binary.BigEndian.PutUint16(f[42:44], offM)
		binary.BigEndian.PutUint32(f[44:48], ident)
		copy(f[48:], chunk)
		frags = append(frags, f)
	}
	return frags
}

func ipv4Checksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	if len(hdr)%2 == 1 {
		sum += uint32(hdr[len(hdr)-1]) << 8
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
