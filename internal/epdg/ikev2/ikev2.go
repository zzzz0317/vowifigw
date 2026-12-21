package ikev2

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"hash"
	"math/big"
	"net/netip"
	"strings"
)

// RFC 7296 & RFC 7383 IKEv2 Constants
const (
	VersionIKEv2 = 0x20

	// Exchange Types
	ExchIKESAInit     = 34
	ExchIKEAuth       = 35
	ExchCreateChildSA = 36
	ExchInformational = 37

	// Header Flags
	FlagInitiator = 0x08
	FlagVersion   = 0x10
	FlagResponse  = 0x20

	// Payload Types
	PayloadNone    = 0
	PayloadSA      = 33
	PayloadKE      = 34
	PayloadIDi     = 35
	PayloadIDr     = 36
	PayloadCERT    = 37
	PayloadCERTREQ = 38
	PayloadAUTH    = 39
	PayloadNonce   = 40
	PayloadNotify  = 41
	PayloadDelete  = 42
	PayloadVendor  = 43
	PayloadTSi     = 44
	PayloadTSr     = 45
	PayloadSK      = 46
	PayloadCP      = 47
	PayloadEAP     = 48
	PayloadSKF     = 53 // RFC 7383 Encrypted Fragment

	// Protocol IDs
	ProtoIKE = 1
	ProtoESP = 3

	// Transform Types
	TransTypeENCR  = 1
	TransTypePRF   = 2
	TransTypeINTEG = 3
	TransTypeDH    = 4
	TransTypeESN   = 5

	// Encryption IDs
	ENCR_AES_CBC = 12

	// PRF IDs
	PRF_HMAC_SHA1     = 2
	PRF_HMAC_SHA2_256 = 5

	// Integrity IDs
	AUTH_HMAC_SHA1_96      = 2
	AUTH_HMAC_SHA2_256_128 = 12

	// Diffie-Hellman Groups
	DH_MODP_1024 = 2
	DH_MODP_2048 = 14

	// Identity Types
	ID_IPV4_ADDR   = 1
	ID_FQDN        = 2
	ID_RFC822_ADDR = 3
	ID_IPV6_ADDR   = 5
	ID_KEY_ID      = 11

	// Auth Methods
	AuthMethodSharedKeyMIC = 2

	// Configuration Payload (CP) Types & Attributes (RFC 7296 + 3GPP TS 24.302)
	CFG_REQUEST = 1
	CFG_REPLY   = 2

	AttrInternalIP4Address = 1
	AttrInternalIP4Netmask = 2
	AttrInternalIP4DNS     = 3
	AttrInternalIP6Address = 8
	AttrInternalIP6DNS     = 10
	AttrInternalIP6Subnet  = 15
	AttrPCSCFIP4Address    = 20    // IANA RFC 7651 / 3GPP TS 24.302 P_CSCF_IP4_ADDRESS (MUST be 20 in CFG_REQUEST!)
	AttrPCSCFIP6Address    = 21    // IANA RFC 7651 / 3GPP TS 24.302 P_CSCF_IP6_ADDRESS (MUST be 21 in CFG_REQUEST!)
	AttrPCSCFIP4Private    = 16384 // Legacy private 0x4000 fallback (accepted in CFG_REPLY)
	AttrPCSCFIP6Private    = 16385 // Legacy private 0x4001 fallback (accepted in CFG_REPLY)

	// Notify Message Types (RFC 7296 / RFC 7383 / 3GPP TS 24.302)
	NotifyUnsupportedCriticalPayload = 1
	NotifyInvalidSyntax              = 7
	NotifyNoProposalChosen           = 14
	NotifyInvalidKEPayload           = 17
	NotifyAuthenticationFailed       = 24
	NotifySinglePairRequired         = 34
	NotifyNoAdditionalSAs            = 35
	NotifyInternalAddressFailure     = 36
	NotifyFailedCPRequired           = 37
	NotifyTSUnacceptable             = 38
	NotifyTemporaryFailure           = 43
	NotifyChildSANotFound            = 44

	NotifyInitialContact            = 16384
	NotifyNATDetectionSourceIP      = 16388
	NotifyNATDetectionDestinationIP = 16389
	NotifyRekeySA                   = 16393
	NotifyMultipleAuthSupported     = 16404
	NotifyEAPOnlyAuthentication     = 16417
	NotifyIKEv2FragmentationSupp    = 16430 // RFC 7383
	Notify3GPPDeviceIdentity        = 41101 // 3GPP TS 24.302 §8.2.9.2 DEVICE_IDENTITY
	Notify3GPPBackoffTimer          = 41041 // 3GPP TS 24.302 §8.2.9.1 BACKOFF_TIMER
)

// RFC 3526 Group 14 (2048-bit MODP) Prime, generator = 2
var modp2048PrimeHex = "" +
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
	"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
	"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
	"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
	"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
	"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
	"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
	"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
	"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
	"15728E5A8AACAA68FFFFFFFFFFFFFFFF"

var modp1024PrimeHex = "" +
	"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
	"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
	"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
	"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381" +
	"FFFFFFFFFFFFFFFF"

// DHKeyPair holds a MODP Diffie-Hellman key pair.
type DHKeyPair struct {
	Group  uint16
	Prime  *big.Int
	ByteSz int
	Priv   *big.Int
	Pub    []byte
}

func GenerateDH(group uint16) (*DHKeyPair, error) {
	var pHex string
	var sz int
	switch group {
	case DH_MODP_2048:
		pHex = modp2048PrimeHex
		sz = 256
	case DH_MODP_1024:
		pHex = modp1024PrimeHex
		sz = 128
	default:
		return nil, fmt.Errorf("ikev2: unsupported DH group %d", group)
	}
	p, ok := new(big.Int).SetString(pHex, 16)
	if !ok {
		return nil, fmt.Errorf("ikev2: invalid prime")
	}
	privBytes := make([]byte, 32)
	if _, err := rand.Read(privBytes); err != nil {
		return nil, err
	}
	priv := new(big.Int).SetBytes(privBytes)
	pubInt := new(big.Int).Exp(big.NewInt(2), priv, p)
	pub := make([]byte, sz)
	pubBytes := pubInt.Bytes()
	copy(pub[sz-len(pubBytes):], pubBytes)

	return &DHKeyPair{
		Group:  group,
		Prime:  p,
		ByteSz: sz,
		Priv:   priv,
		Pub:    pub,
	}, nil
}

func (d *DHKeyPair) ComputeShared(peerPub []byte) ([]byte, error) {
	if len(peerPub) != d.ByteSz {
		return nil, fmt.Errorf("ikev2: peer DH public key length %d != %d", len(peerPub), d.ByteSz)
	}
	peerInt := new(big.Int).SetBytes(peerPub)
	if peerInt.Cmp(big.NewInt(1)) <= 0 || peerInt.Cmp(new(big.Int).Sub(d.Prime, big.NewInt(1))) >= 0 {
		return nil, fmt.Errorf("ikev2: invalid peer DH public key value")
	}
	sharedInt := new(big.Int).Exp(peerInt, d.Priv, d.Prime)
	shared := make([]byte, d.ByteSz)
	sb := sharedInt.Bytes()
	copy(shared[d.ByteSz-len(sb):], sb)
	return shared, nil
}

// CryptoSuite implements negotiated IKEv2 PRF, Encryption, and Integrity operations.
type CryptoSuite struct {
	EncrID     uint16
	EncrKeyLen int // bytes (16 or 32)
	PRFID      uint16
	IntegID    uint16

	SK_d  []byte
	SK_ai []byte
	SK_ar []byte
	SK_ei []byte
	SK_er []byte
	SK_pi []byte
	SK_pr []byte
}

func (c *CryptoSuite) PRF(key, data []byte) []byte {
	var h func() hash.Hash
	switch c.PRFID {
	case PRF_HMAC_SHA2_256:
		h = sha256.New
	default:
		h = sha1.New
	}
	m := hmac.New(h, key)
	m.Write(data)
	return m.Sum(nil)
}

func (c *CryptoSuite) PRFLen() int {
	if c.PRFID == PRF_HMAC_SHA2_256 {
		return 32
	}
	return 20
}

func (c *CryptoSuite) IntegKeyLen() int {
	if c.IntegID == AUTH_HMAC_SHA2_256_128 {
		return 32
	}
	return 20
}

func (c *CryptoSuite) ICVLen() int {
	if c.IntegID == AUTH_HMAC_SHA2_256_128 {
		return 16
	}
	return 12
}

// PRFPlus implements RFC 7296 §2.13 prf+(K, S) = T1 | T2 | T3 | ...
func (c *CryptoSuite) PRFPlus(key, seed []byte, totalBytes int) []byte {
	var out []byte
	var prev []byte
	iter := byte(1)
	for len(out) < totalBytes {
		in := make([]byte, 0, len(prev)+len(seed)+1)
		in = append(in, prev...)
		in = append(in, seed...)
		in = append(in, iter)
		prev = c.PRF(key, in)
		out = append(out, prev...)
		iter++
	}
	return out[:totalBytes]
}

// DeriveIKESAKeys computes SKEYSEED and SK_d, SK_ai, SK_ar, SK_ei, SK_er, SK_pi, SK_pr.
func (c *CryptoSuite) DeriveIKESAKeys(ni, nr, sharedDH []byte, spiI, spiR uint64) {
	nonceConcat := make([]byte, 0, len(ni)+len(nr))
	nonceConcat = append(nonceConcat, ni...)
	nonceConcat = append(nonceConcat, nr...)
	skeyseed := c.PRF(nonceConcat, sharedDH)

	seed := make([]byte, len(nonceConcat)+16)
	copy(seed, nonceConcat)
	binary.BigEndian.PutUint64(seed[len(nonceConcat):], spiI)
	binary.BigEndian.PutUint64(seed[len(nonceConcat)+8:], spiR)

	pLen := c.PRFLen()
	aLen := c.IntegKeyLen()
	eLen := c.EncrKeyLen
	total := pLen + 2*aLen + 2*eLen + 2*pLen

	km := c.PRFPlus(skeyseed, seed, total)
	off := 0
	take := func(n int) []byte {
		b := append([]byte(nil), km[off:off+n]...)
		off += n
		return b
	}
	c.SK_d = take(pLen)
	c.SK_ai = take(aLen)
	c.SK_ar = take(aLen)
	c.SK_ei = take(eLen)
	c.SK_er = take(eLen)
	c.SK_pi = take(pLen)
	c.SK_pr = take(pLen)
}

// DeriveChildSAKeys derives KEYMAT = prf+(SK_d, [g^ir |] Ni | Nr) -> (encrI, integI, encrR, integR).
func (c *CryptoSuite) DeriveChildSAKeys(ni, nr, pfsShared []byte, childEncrBytes, childIntegBytes int) (encrI, integI, encrR, integR []byte) {
	var seed []byte
	if len(pfsShared) > 0 {
		seed = append(seed, pfsShared...)
	}
	seed = append(seed, ni...)
	seed = append(seed, nr...)

	km := c.PRFPlus(c.SK_d, seed, 2*(childEncrBytes+childIntegBytes))
	off := 0
	take := func(n int) []byte {
		b := append([]byte(nil), km[off:off+n]...)
		off += n
		return b
	}
	encrI = take(childEncrBytes)
	integI = take(childIntegBytes)
	encrR = take(childEncrBytes)
	integR = take(childIntegBytes)
	return
}

// ComputeAUTH computes RFC 7296 §2.15 / §2.16 EAP MSK AUTH = prf(prf(SharedSecret, "Key Pad for IKEv2"), SignedOctets).
func (c *CryptoSuite) ComputeAUTH(msk []byte, initPacketBytes, peerNonce []byte, idPayloadBody []byte, isInitiator bool) []byte {
	secret := msk
	if len(secret) > 32 {
		// RFC 4187 / RFC 7296 §2.16: For EAP-AKA, first 32 octets of MSK are used when MSK is 64 octets?
		//Wait: RFC 7296 §2.16 states: "The shared key from EAP is the MSK... Notice that MSK is typically 64 octets!"
		// Both full 64-byte MSK (RFC 7296 §2.16) is passed directly into prf(MSK, "Key Pad for IKEv2").
		secret = msk
	}
	keyPad := c.PRF(secret, []byte("Key Pad for IKEv2"))
	skP := c.SK_pi
	if !isInitiator {
		skP = c.SK_pr
	}
	macID := c.PRF(skP, idPayloadBody)

	signed := make([]byte, 0, len(initPacketBytes)+len(peerNonce)+len(macID))
	signed = append(signed, initPacketBytes...)
	signed = append(signed, peerNonce...)
	signed = append(signed, macID...)
	return c.PRF(keyPad, signed)
}

func (c *CryptoSuite) computeICV(key, pkt []byte) []byte {
	var h func() hash.Hash
	if c.IntegID == AUTH_HMAC_SHA2_256_128 {
		h = sha256.New
	} else {
		h = sha1.New
	}
	m := hmac.New(h, key)
	m.Write(pkt)
	return m.Sum(nil)[:c.ICVLen()]
}

// Header represents the 28-byte IKEv2 fixed header.
type Header struct {
	SPIi        uint64
	SPIr        uint64
	NextPayload byte
	Version     byte
	Exchange    byte
	Flags       byte
	MessageID   uint32
	Length      uint32
}

func ParseHeader(pkt []byte) (Header, error) {
	if len(pkt) < 28 {
		return Header{}, fmt.Errorf("ikev2: packet shorter than 28-byte header (%d)", len(pkt))
	}
	return Header{
		SPIi:        binary.BigEndian.Uint64(pkt[0:8]),
		SPIr:        binary.BigEndian.Uint64(pkt[8:16]),
		NextPayload: pkt[16],
		Version:     pkt[17],
		Exchange:    pkt[18],
		Flags:       pkt[19],
		MessageID:   binary.BigEndian.Uint32(pkt[20:24]),
		Length:      binary.BigEndian.Uint32(pkt[24:28]),
	}, nil
}

// RawPayload holds one decoded IKEv2 generic payload.
type RawPayload struct {
	Type     byte
	Critical bool
	Body     []byte // excludes 4-byte generic payload header
}

// EncodePayloads chains generic payloads and returns (firstPayloadType, encodedBytes).
func EncodePayloads(list []RawPayload) (byte, []byte) {
	if len(list) == 0 {
		return PayloadNone, nil
	}
	var buf bytes.Buffer
	for i, p := range list {
		next := byte(PayloadNone)
		if i+1 < len(list) {
			next = list[i+1].Type
		}
		crit := byte(0)
		if p.Critical {
			crit = 0x80
		}
		pLen := 4 + len(p.Body)
		var hdr [4]byte
		hdr[0] = next
		hdr[1] = crit
		binary.BigEndian.PutUint16(hdr[2:4], uint16(pLen))
		buf.Write(hdr[:])
		buf.Write(p.Body)
	}
	return list[0].Type, buf.Bytes()
}

// DecodePayloads unpacks chained generic payloads starting from firstType.
func DecodePayloads(firstType byte, buf []byte) ([]RawPayload, error) {
	var out []RawPayload
	curType := firstType
	off := 0
	for curType != PayloadNone && off < len(buf) {
		if off+4 > len(buf) {
			return nil, fmt.Errorf("ikev2: truncated generic payload header at %d", off)
		}
		nextType := buf[off]
		crit := (buf[off+1] & 0x80) != 0
		pLen := int(binary.BigEndian.Uint16(buf[off+2 : off+4]))
		if pLen < 4 || off+pLen > len(buf) {
			return nil, fmt.Errorf("ikev2: invalid payload %d length %d at %d (buf=%d)", curType, pLen, off, len(buf))
		}
		out = append(out, RawPayload{
			Type:     curType,
			Critical: crit,
			Body:     append([]byte(nil), buf[off+4:off+pLen]...),
		})
		off += pLen
		curType = nextType
	}
	return out, nil
}

// BuildCleartextMessage builds an unencrypted IKEv2 message (e.g. IKE_SA_INIT).
func BuildCleartextMessage(spiI, spiR uint64, exch, flags byte, msgID uint32, payloads []RawPayload) []byte {
	first, body := EncodePayloads(payloads)
	out := make([]byte, 28+len(body))
	binary.BigEndian.PutUint64(out[0:8], spiI)
	binary.BigEndian.PutUint64(out[8:16], spiR)
	out[16] = first
	out[17] = VersionIKEv2
	out[18] = exch
	out[19] = flags
	binary.BigEndian.PutUint32(out[20:24], msgID)
	binary.BigEndian.PutUint32(out[24:28], uint32(len(out)))
	copy(out[28:], body)
	return out
}

// BuildEncryptedMessage encrypts payloads inside an SK payload (or multiple RFC 7383 SKF fragment messages if > maxFragSize).
func (c *CryptoSuite) BuildEncryptedMessage(spiI, spiR uint64, exch, flags byte, msgID uint32, payloads []RawPayload, isInitiator bool, maxFragSize int) ([][]byte, error) {
	first, innerPlain := EncodePayloads(payloads)
	encKey := c.SK_ei
	intKey := c.SK_ai
	if !isInitiator {
		encKey = c.SK_er
		intKey = c.SK_ar
	}

	// RFC 7383 outbound fragmentation when innerPlain exceeds threshold
	if maxFragSize > 500 && 28+4+16+len(innerPlain)+16+c.ICVLen() > maxFragSize {
		return c.buildEncryptedFragments(spiI, spiR, exch, flags, msgID, first, innerPlain, encKey, intKey, maxFragSize)
	}

	pkt, err := c.encryptSingleSK(spiI, spiR, exch, flags, msgID, PayloadSK, first, nil, innerPlain, encKey, intKey)
	if err != nil {
		return nil, err
	}
	return [][]byte{pkt}, nil
}

func (c *CryptoSuite) buildEncryptedFragments(spiI, spiR uint64, exch, flags byte, msgID uint32, first byte, innerPlain, encKey, intKey []byte, maxFragSize int) ([][]byte, error) {
	overhead := 28 + 8 + 16 + 16 + c.ICVLen()
	chunkSize := maxFragSize - overhead
	if chunkSize < 256 {
		chunkSize = 512
	}
	totalFrags := (len(innerPlain) + chunkSize - 1) / chunkSize
	var out [][]byte
	for idx := 0; idx < totalFrags; idx++ {
		start := idx * chunkSize
		end := start + chunkSize
		if end > len(innerPlain) {
			end = len(innerPlain)
		}
		var fragHdr [4]byte
		binary.BigEndian.PutUint16(fragHdr[0:2], uint16(idx+1))
		binary.BigEndian.PutUint16(fragHdr[2:4], uint16(totalFrags))

		nextP := byte(PayloadNone)
		if idx == 0 {
			nextP = first
		}
		pkt, err := c.encryptSingleSK(spiI, spiR, exch, flags, msgID, PayloadSKF, nextP, fragHdr[:], innerPlain[start:end], encKey, intKey)
		if err != nil {
			return nil, err
		}
		out = append(out, pkt)
	}
	return out, nil
}

func (c *CryptoSuite) encryptSingleSK(spiI, spiR uint64, exch, flags byte, msgID uint32, skPayloadType, innerFirst byte, extraSKHdr, plain, encKey, intKey []byte) ([]byte, error) {
	blk, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, err
	}
	padLen := (16 - ((len(plain) + 1) % 16)) % 16
	paddedLen := len(plain) + padLen + 1
	icvLen := c.ICVLen()
	skLen := 4 + len(extraSKHdr) + 16 + paddedLen + icvLen
	totalLen := 28 + skLen

	out := make([]byte, totalLen)
	binary.BigEndian.PutUint64(out[0:8], spiI)
	binary.BigEndian.PutUint64(out[8:16], spiR)
	out[16] = skPayloadType
	out[17] = VersionIKEv2
	out[18] = exch
	out[19] = flags
	binary.BigEndian.PutUint32(out[20:24], msgID)
	binary.BigEndian.PutUint32(out[24:28], uint32(totalLen))

	// Generic SK/SKF header
	out[28] = innerFirst
	out[29] = 0
	binary.BigEndian.PutUint16(out[30:32], uint16(skLen))
	pos := 32
	if len(extraSKHdr) > 0 {
		copy(out[pos:], extraSKHdr)
		pos += len(extraSKHdr)
	}

	iv := out[pos : pos+16]
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	pos += 16

	encBuf := out[pos : pos+paddedLen]
	copy(encBuf, plain)
	encBuf[len(plain)+padLen] = byte(padLen)
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(encBuf, encBuf)
	pos += paddedLen

	icv := c.computeICV(intKey, out[:pos])
	copy(out[pos:], icv)
	return out, nil
}

// DecryptMessage verifies ICV and decrypts an incoming SK message (or reassembled SKF payload).
func (c *CryptoSuite) DecryptMessage(pkt []byte, fromResponder bool) (Header, []RawPayload, error) {
	hdr, err := ParseHeader(pkt)
	if err != nil {
		return Header{}, nil, err
	}
	if int(hdr.Length) <= len(pkt) {
		pkt = pkt[:hdr.Length]
	}
	if hdr.NextPayload != PayloadSK {
		// Unencrypted message (e.g., unauthenticated error notify)
		pl, derr := DecodePayloads(hdr.NextPayload, pkt[28:])
		return hdr, pl, derr
	}

	plain, innerFirst, err := c.decryptSKOrSKF(pkt, fromResponder, false)
	if err != nil {
		return hdr, nil, err
	}
	pl, err := DecodePayloads(innerFirst, plain)
	return hdr, pl, err
}

// FragmentCollector reassembles inbound RFC 7383 SKF fragments for a given MessageID.
type FragmentCollector struct {
	msgID      uint32
	total      uint16
	innerFirst byte
	parts      map[uint16][]byte
}

// FeedSKF validates & decrypts one SKF packet. When all fragments for msgID arrive, complete=true and decoded payloads are returned!
func (c *CryptoSuite) FeedSKF(fc *FragmentCollector, pkt []byte, fromResponder bool) (hdr Header, payloads []RawPayload, complete bool, err error) {
	hdr, err = ParseHeader(pkt)
	if err != nil {
		return hdr, nil, false, err
	}
	if int(hdr.Length) <= len(pkt) {
		pkt = pkt[:hdr.Length]
	}
	if hdr.NextPayload != PayloadSKF || len(pkt) < 36 {
		return hdr, nil, false, fmt.Errorf("ikev2: not an SKF packet")
	}

	fragNum := binary.BigEndian.Uint16(pkt[32:34])
	totalFrags := binary.BigEndian.Uint16(pkt[34:36])
	if fragNum == 0 || totalFrags == 0 || fragNum > totalFrags {
		return hdr, nil, false, fmt.Errorf("ikev2: invalid SKF fragment numbers %d/%d", fragNum, totalFrags)
	}

	chunk, innerFirst, err := c.decryptSKOrSKF(pkt, fromResponder, true)
	if err != nil {
		return hdr, nil, false, err
	}

	if fc.parts == nil || fc.msgID != hdr.MessageID || fc.total != totalFrags {
		fc.msgID = hdr.MessageID
		fc.total = totalFrags
		fc.parts = make(map[uint16][]byte, int(totalFrags))
	}
	if fragNum == 1 {
		fc.innerFirst = innerFirst
	}
	fc.parts[fragNum] = chunk

	if len(fc.parts) < int(totalFrags) {
		return hdr, nil, false, nil
	}

	var full bytes.Buffer
	for i := uint16(1); i <= totalFrags; i++ {
		full.Write(fc.parts[i])
	}
	fc.parts = nil

	pl, err := DecodePayloads(fc.innerFirst, full.Bytes())
	return hdr, pl, true, err
}

func (c *CryptoSuite) decryptSKOrSKF(pkt []byte, fromResponder, isSKF bool) (plain []byte, innerFirst byte, err error) {
	encKey := c.SK_er
	intKey := c.SK_ar
	if !fromResponder {
		encKey = c.SK_ei
		intKey = c.SK_ai
	}
	icvLen := c.ICVLen()
	extraHdr := 0
	if isSKF {
		extraHdr = 4
	}
	minLen := 28 + 4 + extraHdr + 16 + 16 + icvLen
	if len(pkt) < minLen {
		return nil, 0, fmt.Errorf("ikev2: SK/SKF packet too short (%d < %d)", len(pkt), minLen)
	}

	bodyEnd := len(pkt) - icvLen
	expectedICV := c.computeICV(intKey, pkt[:bodyEnd])
	if !hmac.Equal(expectedICV, pkt[bodyEnd:]) {
		return nil, 0, fmt.Errorf("ikev2: SK/SKF HMAC integrity verification failed")
	}

	innerFirst = pkt[28]
	ivStart := 32 + extraHdr
	iv := pkt[ivStart : ivStart+16]
	cipherBuf := pkt[ivStart+16 : bodyEnd]
	if len(cipherBuf) == 0 || len(cipherBuf)%16 != 0 {
		return nil, 0, fmt.Errorf("ikev2: SK ciphertext not 16-byte aligned (%d)", len(cipherBuf))
	}

	blk, err := aes.NewCipher(encKey)
	if err != nil {
		return nil, 0, err
	}
	dec := make([]byte, len(cipherBuf))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(dec, cipherBuf)

	padLen := int(dec[len(dec)-1])
	if padLen+1 > len(dec) {
		return nil, 0, fmt.Errorf("ikev2: invalid SK padding length %d", padLen)
	}
	return dec[:len(dec)-1-padLen], innerFirst, nil
}

// --- Payload Builders & Parsers ---

type Proposal struct {
	Num        byte
	ProtocolID byte
	SPI        []byte
	Transforms []Transform
}

type Transform struct {
	Type   byte
	ID     uint16
	KeyLen uint16 // optional attribute type 14 (Key Length in bits)
}

func BuildSAPayload(proposals []Proposal) RawPayload {
	var buf bytes.Buffer
	for i, p := range proposals {
		var pBody bytes.Buffer
		for j, tr := range p.Transforms {
			var attr []byte
			if tr.KeyLen > 0 {
				attr = make([]byte, 4)
				binary.BigEndian.PutUint16(attr[0:2], 0x8000|14) // TV attribute: Key Length
				binary.BigEndian.PutUint16(attr[2:4], tr.KeyLen)
			}
			lastTr := byte(3)
			if j == len(p.Transforms)-1 {
				lastTr = 0
			}
			trLen := 8 + len(attr)
			var th [8]byte
			th[0] = lastTr
			th[1] = 0
			binary.BigEndian.PutUint16(th[2:4], uint16(trLen))
			th[4] = tr.Type
			th[5] = 0
			binary.BigEndian.PutUint16(th[6:8], tr.ID)
			pBody.Write(th[:])
			pBody.Write(attr)
		}

		lastProp := byte(2)
		if i == len(proposals)-1 {
			lastProp = 0
		}
		propLen := 8 + len(p.SPI) + pBody.Len()
		var ph [8]byte
		ph[0] = lastProp
		ph[1] = 0
		binary.BigEndian.PutUint16(ph[2:4], uint16(propLen))
		ph[4] = p.Num
		ph[5] = p.ProtocolID
		ph[6] = byte(len(p.SPI))
		ph[7] = byte(len(p.Transforms))
		buf.Write(ph[:])
		buf.Write(p.SPI)
		buf.Write(pBody.Bytes())
	}
	return RawPayload{Type: PayloadSA, Body: buf.Bytes()}
}

func ParseSAPayload(body []byte) ([]Proposal, error) {
	var out []Proposal
	off := 0
	for off < len(body) {
		if off+8 > len(body) {
			return nil, fmt.Errorf("truncated SA proposal")
		}
		lastProp := body[off]
		propLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		if propLen < 8 || off+propLen > len(body) {
			return nil, fmt.Errorf("invalid SA proposal len %d", propLen)
		}
		pNum := body[off+4]
		protoID := body[off+5]
		spiSz := int(body[off+6])
		numTr := int(body[off+7])
		if 8+spiSz > propLen {
			return nil, fmt.Errorf("invalid SPI size")
		}
		spi := append([]byte(nil), body[off+8:off+8+spiSz]...)

		var trs []Transform
		tOff := off + 8 + spiSz
		pEnd := off + propLen
		for k := 0; k < numTr && tOff < pEnd; k++ {
			if tOff+8 > pEnd {
				return nil, fmt.Errorf("truncated transform")
			}
			trLen := int(binary.BigEndian.Uint16(body[tOff+2 : tOff+4]))
			if trLen < 8 || tOff+trLen > pEnd {
				return nil, fmt.Errorf("invalid transform len")
			}
			tr := Transform{
				Type: body[tOff+4],
				ID:   binary.BigEndian.Uint16(body[tOff+6 : tOff+8]),
			}
			if trLen >= 12 {
				attrType := binary.BigEndian.Uint16(body[tOff+8 : tOff+10])
				if attrType == (0x8000 | 14) {
					tr.KeyLen = binary.BigEndian.Uint16(body[tOff+10 : tOff+12])
				}
			}
			trs = append(trs, tr)
			tOff += trLen
		}

		out = append(out, Proposal{
			Num:        pNum,
			ProtocolID: protoID,
			SPI:        spi,
			Transforms: trs,
		})
		off += propLen
		if lastProp == 0 {
			break
		}
	}
	return out, nil
}

func BuildKEPayload(dhGroup uint16, pub []byte) RawPayload {
	b := make([]byte, 4+len(pub))
	binary.BigEndian.PutUint16(b[0:2], dhGroup)
	copy(b[4:], pub)
	return RawPayload{Type: PayloadKE, Body: b}
}

func BuildIDPayload(payloadType, idType byte, data []byte) RawPayload {
	b := make([]byte, 4+len(data))
	b[0] = idType
	copy(b[4:], data)
	return RawPayload{Type: payloadType, Body: b}
}

func BuildAUTHPayload(method byte, authData []byte) RawPayload {
	b := make([]byte, 4+len(authData))
	b[0] = method
	copy(b[4:], authData)
	return RawPayload{Type: PayloadAUTH, Body: b}
}

// ParseAUTHPayload extracts the authentication method and AUTH data from an
// IKEv2 AUTH payload body.
func ParseAUTHPayload(body []byte) (method byte, authData []byte, ok bool) {
	if len(body) < 4 {
		return 0, nil, false
	}
	return body[0], body[4:], true
}

// ParseIDPayload extracts the ID type and identification data from an ID
// payload body (the generic payload header is already stripped).
func ParseIDPayload(body []byte) (idType byte, data []byte, ok bool) {
	if len(body) < 4 {
		return 0, nil, false
	}
	return body[0], body[4:], true
}

// MatchIDPayload compares a received ID payload with the expected payload.
// FQDN matching is case-insensitive and ignores a trailing root dot.
func MatchIDPayload(body, expectedBody []byte) bool {
	gotType, gotData, ok := ParseIDPayload(body)
	if !ok {
		return false
	}
	wantType, wantData, ok := ParseIDPayload(expectedBody)
	if !ok || gotType != wantType {
		return false
	}
	if gotType == ID_FQDN {
		got := strings.TrimSuffix(string(gotData), ".")
		want := strings.TrimSuffix(string(wantData), ".")
		return strings.EqualFold(got, want)
	}
	return bytes.Equal(gotData, wantData)
}

func BuildNotifyPayload(protoID byte, spi []byte, notifyType uint16, data []byte) RawPayload {
	b := make([]byte, 4+len(spi)+len(data))
	b[0] = protoID
	b[1] = byte(len(spi))
	binary.BigEndian.PutUint16(b[2:4], notifyType)
	copy(b[4:], spi)
	copy(b[4+len(spi):], data)
	return RawPayload{Type: PayloadNotify, Body: b}
}

func ParseNotifyPayload(body []byte) (protoID byte, notifyType uint16, spi, data []byte, ok bool) {
	if len(body) < 4 {
		return 0, 0, nil, nil, false
	}
	protoID = body[0]
	spiLen := int(body[1])
	notifyType = binary.BigEndian.Uint16(body[2:4])
	if 4+spiLen > len(body) {
		return 0, 0, nil, nil, false
	}
	spi = body[4 : 4+spiLen]
	data = body[4+spiLen:]
	return protoID, notifyType, spi, data, true
}

// ComputeNATDetectionHash computes SHA1(SPIi | SPIr | IP | Port) per RFC 7296 §2.23.
func ComputeNATDetectionHash(spiI, spiR uint64, ap netip.AddrPort) []byte {
	h := sha1.New()
	var sb [16]byte
	binary.BigEndian.PutUint64(sb[0:8], spiI)
	binary.BigEndian.PutUint64(sb[8:16], spiR)
	h.Write(sb[:])
	if ap.Addr().Is4() {
		ip4 := ap.Addr().As4()
		h.Write(ip4[:])
	} else {
		ip6 := ap.Addr().As16()
		h.Write(ip6[:])
	}
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], ap.Port())
	h.Write(pb[:])
	return h.Sum(nil)
}

// Encode3GPPDeviceIdentity encodes an IMEI (15 digits) or IMEISV (16 digits) per 3GPP TS 24.302 §8.2.9.2.
func Encode3GPPDeviceIdentity(imei, imeisv string) []byte {
	digits := imeisv
	idType := byte(2) // 2 = IMEISV, 1 = IMEI
	if len(digits) != 16 {
		if len(imei) == 15 {
			digits = imei
			idType = 1
		} else {
			return nil
		}
	}
	// TBCD encoding: low nibble = even-indexed digit, high nibble = odd-indexed digit (0xF filler for odd length)
	bcdLen := (len(digits) + 1) / 2
	bcd := make([]byte, bcdLen)
	for i := 0; i < bcdLen; i++ {
		lo := digits[i*2] - '0'
		hi := byte(0x0F)
		if i*2+1 < len(digits) {
			hi = digits[i*2+1] - '0'
		}
		bcd[i] = (hi << 4) | (lo & 0x0F)
	}
	out := make([]byte, 3+len(bcd))
	binary.BigEndian.PutUint16(out[0:2], uint16(1+len(bcd)))
	out[2] = idType
	copy(out[3:], bcd)
	return out
}

// BuildCPRequest constructs CFG_REQUEST for "v6", "v4", or "dual" IMS PDN attachment.
func BuildCPRequest(cpMode string) RawPayload {
	var buf bytes.Buffer
	buf.Write([]byte{CFG_REQUEST, 0, 0, 0})

	addEmptyAttr := func(attrType uint16) {
		var a [4]byte
		binary.BigEndian.PutUint16(a[0:2], attrType)
		binary.BigEndian.PutUint16(a[2:4], 0)
		buf.Write(a[:])
	}

	if cpMode == "v6" || cpMode == "dual" {
		addEmptyAttr(AttrInternalIP6Address)
		addEmptyAttr(AttrInternalIP6DNS)
		addEmptyAttr(AttrPCSCFIP6Address)
	}
	if cpMode == "v4" || cpMode == "dual" {
		addEmptyAttr(AttrInternalIP4Address)
		addEmptyAttr(AttrInternalIP4DNS)
		addEmptyAttr(AttrPCSCFIP4Address)
	}
	return RawPayload{Type: PayloadCP, Body: buf.Bytes()}
}

// CPConfig holds network configuration assigned by the ePDG in CFG_REPLY.
type CPConfig struct {
	IPv4  netip.Addr
	IPv6  netip.Addr
	DNS   []netip.Addr
	PCSCF []netip.Addr
}

func ParseCPReply(body []byte) (CPConfig, error) {
	var cfg CPConfig
	if len(body) < 4 {
		return cfg, fmt.Errorf("CP payload too short")
	}
	off := 4
	for off+4 <= len(body) {
		aType := binary.BigEndian.Uint16(body[off:off+2]) & 0x7FFF
		aLen := int(binary.BigEndian.Uint16(body[off+2 : off+4]))
		if off+4+aLen > len(body) {
			break
		}
		val := body[off+4 : off+4+aLen]
		off += 4 + aLen

		switch aType {
		case AttrInternalIP4Address:
			if len(val) >= 4 {
				var b4 [4]byte
				copy(b4[:], val[:4])
				cfg.IPv4 = netip.AddrFrom4(b4)
			}
		case AttrInternalIP6Address, AttrInternalIP6Subnet:
			if len(val) >= 16 {
				var b16 [16]byte
				copy(b16[:], val[:16])
				// If ePDG gave a /64 prefix with zero interface ID, assign ::1 so address is usable
				allZeroIID := true
				for i := 8; i < 16; i++ {
					if b16[i] != 0 {
						allZeroIID = false
						break
					}
				}
				if allZeroIID && len(val) >= 17 && val[16] <= 64 {
					b16[15] = 1
				}
				cfg.IPv6 = netip.AddrFrom16(b16)
			}
		case AttrInternalIP4DNS:
			if len(val) == 4 {
				var b4 [4]byte
				copy(b4[:], val)
				cfg.DNS = append(cfg.DNS, netip.AddrFrom4(b4))
			}
		case AttrInternalIP6DNS:
			if len(val) >= 16 {
				var b16 [16]byte
				copy(b16[:], val[:16])
				cfg.DNS = append(cfg.DNS, netip.AddrFrom16(b16))
			}
		case AttrPCSCFIP4Address, AttrPCSCFIP4Private:
			if len(val) >= 4 {
				var b4 [4]byte
				copy(b4[:], val[:4])
				ip := netip.AddrFrom4(b4)
				if ip.IsValid() && !ip.IsUnspecified() {
					cfg.PCSCF = append(cfg.PCSCF, ip)
				}
			}
		case AttrPCSCFIP6Address, AttrPCSCFIP6Private:
			if len(val) >= 16 {
				var b16 [16]byte
				copy(b16[:], val[:16])
				ip := netip.AddrFrom16(b16)
				if ip.IsValid() && !ip.IsUnspecified() {
					cfg.PCSCF = append(cfg.PCSCF, ip)
				}
			}
		}
	}
	return cfg, nil
}

// BuildWildcardTS builds TSi or TSr matching 0.0.0.0/0 and/or ::/0 according to cpMode.
func BuildWildcardTS(payloadType byte, cpMode string) RawPayload {
	var selectors [][]byte
	if cpMode == "v6" || cpMode == "dual" {
		// TS_IPV6_ADDR_RANGE (8), len=40
		ts6 := make([]byte, 40)
		ts6[0] = 8
		ts6[1] = 0 // any IP proto
		binary.BigEndian.PutUint16(ts6[2:4], 40)
		binary.BigEndian.PutUint16(ts6[4:6], 0)
		binary.BigEndian.PutUint16(ts6[6:8], 65535)
		for i := 24; i < 40; i++ {
			ts6[i] = 0xFF
		}
		selectors = append(selectors, ts6)
	}
	if cpMode == "v4" || cpMode == "dual" {
		// TS_IPV4_ADDR_RANGE (7), len=16
		ts4 := make([]byte, 16)
		ts4[0] = 7
		ts4[1] = 0
		binary.BigEndian.PutUint16(ts4[2:4], 16)
		binary.BigEndian.PutUint16(ts4[4:6], 0)
		binary.BigEndian.PutUint16(ts4[6:8], 65535)
		for i := 12; i < 16; i++ {
			ts4[i] = 0xFF
		}
		selectors = append(selectors, ts4)
	}

	var buf bytes.Buffer
	buf.Write([]byte{byte(len(selectors)), 0, 0, 0})
	for _, s := range selectors {
		buf.Write(s)
	}
	return RawPayload{Type: payloadType, Body: buf.Bytes()}
}

func BuildDeletePayload(protoID byte, spis [][]byte) RawPayload {
	spiSz := byte(0)
	if len(spis) > 0 {
		spiSz = byte(len(spis[0]))
	}
	var buf bytes.Buffer
	var hdr [4]byte
	hdr[0] = protoID
	hdr[1] = spiSz
	binary.BigEndian.PutUint16(hdr[2:4], uint16(len(spis)))
	buf.Write(hdr[:])
	for _, s := range spis {
		buf.Write(s)
	}
	return RawPayload{Type: PayloadDelete, Body: buf.Bytes()}
}
