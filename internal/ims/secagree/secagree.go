package secagree

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"fmt"
	"hash"
	"log/slog"
	"math"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
)

// ClientParams holds our UE-side RFC 3329 / 3GPP TS 33.203 Security-Client ports & SPIs.
type ClientParams struct {
	PortC uint16
	PortS uint16
	SPIC  uint32
	SPIS  uint32
}

// ServerParams holds the P-CSCF's selected Security-Server mechanism from the 401 Unauthorized response.
type ServerParams struct {
	RawHeader string  // Exact Security-Server header echoed back in Security-Verify!
	Alg       string  // "hmac-sha-1-96" | "hmac-md5-96"
	EAlg      string  // "null" | "aes-cbc" | ""
	Prot      string  // "esp"
	Mod       string  // "trans"
	PortC     uint16
	PortS     uint16
	SPIC      uint32
	SPIS      uint32
	Q         float64
}

// GenerateClientParams allocates unique UE client/server ports and random non-zero SPIs.
func GenerateClientParams(basePort uint16) ClientParams {
	if basePort < 10000 {
		basePort = 41000
	}
	var b [8]byte
	_, _ = rand.Read(b[:])
	spiC := (binary.BigEndian.Uint32(b[0:4]) & 0x7FFFFFFE) | 0x1000
	spiS := spiC + 1
	return ClientParams{
		PortC: basePort,
		PortS: basePort + 1,
		SPIC:  spiC,
		SPIS:  spiS,
	}
}

// NextRekeyClientParams generates fresh candidate SPIs and alternates PortC for Make-Before-Break
// RFC 3329 / 3GPP TS 33.203 re-registration while preserving the UE server port (PortS).
func NextRekeyClientParams(cur ClientParams, basePort uint16) ClientParams {
	if basePort < 10000 {
		basePort = 41000
	}
	portS := cur.PortS
	if portS == 0 {
		portS = basePort + 1
	}
	nextPortC := basePort
	if cur.PortC == basePort {
		nextPortC = basePort + 2
	}
	var spiC, spiS uint32
	for {
		var b [4]byte
		_, _ = rand.Read(b[:])
		spiC = (binary.BigEndian.Uint32(b[:]) & 0x7FFFFFFE) | 0x1000
		spiS = spiC + 1
		if spiC != cur.SPIC && spiC != cur.SPIS && spiS != cur.SPIC && spiS != cur.SPIS {
			break
		}
	}
	return ClientParams{
		PortC: nextPortC,
		PortS: portS,
		SPIC:  spiC,
		SPIS:  spiS,
	}
}

// FormatSecurityClient builds the RFC 3329 `Security-Client` header advertising null & aes-cbc with sha1/md5.
func (c ClientParams) FormatSecurityClient() string {
	entries := []string{
		fmt.Sprintf("ipsec-3gpp;prot=esp;mod=trans;alg=hmac-sha-1-96;ealg=null;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d",
			c.SPIC, c.SPIS, c.PortC, c.PortS),
		fmt.Sprintf("ipsec-3gpp;prot=esp;mod=trans;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d",
			c.SPIC, c.SPIS, c.PortC, c.PortS),
		fmt.Sprintf("ipsec-3gpp;prot=esp;mod=trans;alg=hmac-md5-96;ealg=null;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d",
			c.SPIC, c.SPIS, c.PortC, c.PortS),
		fmt.Sprintf("ipsec-3gpp;prot=esp;mod=trans;alg=hmac-md5-96;ealg=aes-cbc;spi-c=%d;spi-s=%d;port-c=%d;port-s=%d",
			c.SPIC, c.SPIS, c.PortC, c.PortS),
	}
	return strings.Join(entries, ", ")
}

// ParseSecurityServer parses a multi-mechanism `Security-Server` header and selects the highest-`q` supported mechanism.
func ParseSecurityServer(hdrVal string) (ServerParams, error) {
	if strings.TrimSpace(hdrVal) == "" {
		return ServerParams{}, fmt.Errorf("empty Security-Server header")
	}

	parts := strings.Split(hdrVal, ",")
	var best ServerParams
	bestQ := -1.0
	found := false

	for _, rawEntry := range parts {
		entry := strings.TrimSpace(rawEntry)
		if !strings.HasPrefix(strings.ToLower(entry), "ipsec-3gpp") {
			continue
		}
		sp := ServerParams{
			RawHeader: hdrVal,
			Prot:      "esp",
			Mod:       "trans",
			EAlg:      "null",
			Q:         0.1,
		}
		tokens := strings.Split(entry, ";")
		for _, tok := range tokens[1:] {
			kv := strings.SplitN(strings.TrimSpace(tok), "=", 2)
			if len(kv) != 2 {
				continue
			}
			k := strings.ToLower(strings.TrimSpace(kv[0]))
			v := strings.Trim(strings.TrimSpace(kv[1]), `"`)
			switch k {
			case "alg":
				sp.Alg = strings.ToLower(v)
			case "ealg":
				sp.EAlg = strings.ToLower(v)
			case "prot":
				sp.Prot = strings.ToLower(v)
			case "mod":
				sp.Mod = strings.ToLower(v)
			case "spi-c":
				if u, err := parseUint32Auto(v); err == nil {
					sp.SPIC = u
				}
			case "spi-s":
				if u, err := parseUint32Auto(v); err == nil {
					sp.SPIS = u
				}
			case "port-c":
				if u, err := strconv.ParseUint(v, 10, 16); err == nil {
					sp.PortC = uint16(u)
				}
			case "port-s":
				if u, err := strconv.ParseUint(v, 10, 16); err == nil {
					sp.PortS = uint16(u)
				}
			case "q":
				if f, err := strconv.ParseFloat(v, 64); err == nil && !math.IsNaN(f) {
					sp.Q = f
				}
			}
		}

		// Validate supported algorithms (hmac-sha-1-96 / hmac-md5-96 + null / aes-cbc)
		if sp.Alg != "hmac-sha-1-96" && sp.Alg != "hmac-md5-96" {
			continue
		}
		if sp.EAlg != "" && sp.EAlg != "null" && sp.EAlg != "aes-cbc" {
			continue
		}
		if sp.PortS == 0 || sp.SPIS == 0 {
			continue
		}
		if !found || sp.Q > bestQ {
			best = sp
			bestQ = sp.Q
			found = true
		}
	}

	if !found {
		return ServerParams{}, fmt.Errorf("no supported ipsec-3gpp mechanism in Security-Server: %s", hdrVal)
	}
	return best, nil
}

func parseUint32Auto(s string) (uint32, error) {
	u, err := strconv.ParseUint(s, 0, 32)
	return uint32(u), err
}

type saPair struct {
	client  ClientParams
	server  ServerParams
	encKey  []byte // 16-byte CK (used when ealg == "aes-cbc")
	authKey []byte // 20-byte SHA-1 key (IK || 0x00000000) or 16-byte MD5 key (IK)
	useAES  bool
	useSHA1 bool

	seqOutC atomic.Uint32 // UE port_c -> P-CSCF port_s (SPI = server.SPIS)
	seqOutS atomic.Uint32 // UE port_s -> P-CSCF port_c (SPI = server.SPIC)
}

func newSAPair(cli ClientParams, srv ServerParams, ck16, ik16 []byte) (*saPair, error) {
	if len(ck16) != 16 || len(ik16) != 16 {
		return nil, fmt.Errorf("secagree: CK and IK must be 16 bytes")
	}
	useSHA1 := srv.Alg == "hmac-sha-1-96"
	var authKey []byte
	if useSHA1 {
		// 3GPP TS 33.203 Annex I: 128-bit IK is expanded to 160-bit HMAC-SHA-1-96 key by appending 4 zero bytes!
		authKey = make([]byte, 20)
		copy(authKey[0:16], ik16)
	} else {
		authKey = append([]byte(nil), ik16...)
	}
	return &saPair{
		client:  cli,
		server:  srv,
		encKey:  append([]byte(nil), ck16...),
		authKey: authKey,
		useAES:  srv.EAlg == "aes-cbc",
		useSHA1: useSHA1,
	}, nil
}

// Engine implements 100% userspace Transport-Mode ESP (RFC 4303 + 3GPP TS 33.203 key expansion)
// as a transparent packet filter on a SIM's gVisor VirtualNIC!
// Supports Make-Before-Break dual-SA transitions during re-registration.
// Zero kernel XFRM policies, zero root/CAP_NET_ADMIN privileges!
type Engine struct {
	pcscfAddr netip.Addr
	mu        sync.RWMutex
	active    *saPair
	previous  *saPair

	logger      *slog.Logger
	txWrappedC  atomic.Uint64
	txWrappedS  atomic.Uint64
	rxUnwrapped atomic.Uint64
	rxDropped   atomic.Uint64
}

// SetLogger attaches a structured logger to trace sec-agree ESP anomalies and TCP lifecycle events.
func (e *Engine) SetLogger(lg *slog.Logger) {
	e.mu.Lock()
	e.logger = lg
	e.mu.Unlock()
}

func (e *Engine) getLogger() *slog.Logger {
	e.mu.RLock()
	lg := e.logger
	e.mu.RUnlock()
	if lg == nil {
		return slog.Default()
	}
	return lg
}

// Stats returns cumulative counters for outbound wrapped ESP packets (port_c->port_s, port_s->port_c),
// successfully unwrapped inbound ESP packets, and dropped/mismatched inbound ESP packets.
func (e *Engine) Stats() (txC, txS, rxOK, rxDrop uint64) {
	return e.txWrappedC.Load(), e.txWrappedS.Load(), e.rxUnwrapped.Load(), e.rxDropped.Load()
}

func formatTCPFlags(flags byte) string {
	var parts []string
	if flags&0x02 != 0 {
		parts = append(parts, "SYN")
	}
	if flags&0x10 != 0 {
		parts = append(parts, "ACK")
	}
	if flags&0x08 != 0 {
		parts = append(parts, "PSH")
	}
	if flags&0x01 != 0 {
		parts = append(parts, "FIN")
	}
	if flags&0x04 != 0 {
		parts = append(parts, "RST")
	}
	if len(parts) == 0 {
		return fmt.Sprintf("0x%02x", flags)
	}
	return strings.Join(parts, "|")
}

// NewEngine initializes the 4-SA 3GPP IMS IPsec engine from USIM CK (16B) and IK (16B).
func NewEngine(pcscf netip.Addr, cli ClientParams, srv ServerParams, ck16, ik16 []byte) (*Engine, error) {
	pair, err := newSAPair(cli, srv, ck16, ik16)
	if err != nil {
		return nil, err
	}
	return &Engine{
		pcscfAddr: pcscf,
		active:    pair,
	}, nil
}

// Rekey atomically installs a new SA pair as active while retaining the previous SA pair
// for Make-Before-Break in-flight packets during re-registration.
func (e *Engine) Rekey(cli ClientParams, srv ServerParams, ck16, ik16 []byte) error {
	nextPair, err := newSAPair(cli, srv, ck16, ik16)
	if err != nil {
		return err
	}
	e.mu.Lock()
	e.previous = e.active
	e.active = nextPair
	e.mu.Unlock()
	return nil
}

// OutboundFilter intercepts outbound inner IPv4/IPv6 TCP/UDP packets destined to P-CSCF's protected ports
// (server.PortS or server.PortC) and wraps their L4 payload in Transport-Mode ESP!
func (e *Engine) OutboundFilter(rawIP []byte) []byte {
	if len(rawIP) < 20 {
		return rawIP
	}
	ver := rawIP[0] >> 4
	var ipHdrLen int
	var l4Proto byte
	var dstAddr netip.Addr

	switch ver {
	case 4:
		ipHdrLen = int(rawIP[0]&0x0F) * 4
		if len(rawIP) < ipHdrLen+8 {
			return rawIP
		}
		l4Proto = rawIP[9]
		var b4 [4]byte
		copy(b4[:], rawIP[16:20])
		dstAddr = netip.AddrFrom4(b4)
	case 6:
		ipHdrLen = 40
		if len(rawIP) < ipHdrLen+8 {
			return rawIP
		}
		l4Proto = rawIP[6]
		var b16 [16]byte
		copy(b16[:], rawIP[24:40])
		dstAddr = netip.AddrFrom16(b16)
	default:
		return rawIP
	}

	if dstAddr == e.pcscfAddr && (l4Proto == 1 || l4Proto == 58) && len(rawIP) >= ipHdrLen+2 {
		e.getLogger().Warn("secagree outbound ICMP/ICMPv6 toward P-CSCF",
			slog.Int("proto", int(l4Proto)),
			slog.Int("icmp_type", int(rawIP[ipHdrLen])),
			slog.Int("icmp_code", int(rawIP[ipHdrLen+1])),
			slog.Int("len", len(rawIP)),
		)
	}
	if (l4Proto != 6 && l4Proto != 17) || dstAddr != e.pcscfAddr {
		return rawIP
	}

	l4 := rawIP[ipHdrLen:]
	srcPort := binary.BigEndian.Uint16(l4[0:2])
	dstPort := binary.BigEndian.Uint16(l4[2:4])

	e.mu.RLock()
	active := e.active
	previous := e.previous
	e.mu.RUnlock()

	var matched *saPair
	var spi uint32
	var seq uint32
	for _, candidate := range []*saPair{active, previous} {
		if candidate == nil {
			continue
		}
		if srcPort == candidate.client.PortC && dstPort == candidate.server.PortS {
			matched = candidate
			spi = candidate.server.SPIS
			seq = candidate.seqOutC.Add(1)
			e.txWrappedC.Add(1)
			break
		}
		if srcPort == candidate.client.PortS && dstPort == candidate.server.PortC {
			matched = candidate
			spi = candidate.server.SPIC
			seq = candidate.seqOutS.Add(1)
			e.txWrappedS.Add(1)
			break
		}
	}

	if matched == nil {
		if l4Proto == 6 && dstPort != 5060 && srcPort != 5060 {
			tcpFlagsStr := ""
			if len(l4) >= 14 {
				tcpFlagsStr = formatTCPFlags(l4[13])
			}
			var uePortC, uePortS, pcscfPortC, pcscfPortS int
			if active != nil {
				uePortC = int(active.client.PortC)
				uePortS = int(active.client.PortS)
				pcscfPortC = int(active.server.PortC)
				pcscfPortS = int(active.server.PortS)
			}
			e.getLogger().Warn("secagree outbound TCP packet to P-CSCF bypassed ESP (port selector mismatch)",
				slog.Int("src_port", int(srcPort)),
				slog.Int("dst_port", int(dstPort)),
				slog.String("flags", tcpFlagsStr),
				slog.Int("ue_port_c", uePortC),
				slog.Int("ue_port_s", uePortS),
				slog.Int("pcscf_port_c", pcscfPortC),
				slog.Int("pcscf_port_s", pcscfPortS),
			)
		}
		// Unprotected port (e.g. initial REGISTER to 5060, or RTP media!) -> pass untouched
		return rawIP
	}

	if l4Proto == 6 && len(l4) >= 14 && (l4[13]&0x05) != 0 {
		e.getLogger().Debug("secagree outbound protected TCP FIN/RST to P-CSCF",
			slog.Int("src_port", int(srcPort)),
			slog.Int("dst_port", int(dstPort)),
			slog.String("flags", formatTCPFlags(l4[13])),
			slog.Uint64("spi", uint64(spi)),
			slog.Uint64("seq", uint64(seq)),
		)
	}

	espPayload, err := matched.wrapESPTransport(spi, seq, l4Proto, l4)
	if err != nil {
		return rawIP
	}

	out := make([]byte, ipHdrLen+len(espPayload))
	copy(out[:ipHdrLen], rawIP[:ipHdrLen])
	copy(out[ipHdrLen:], espPayload)

	if ver == 4 {
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[9] = 50 // IPPROTO_ESP
		out[10], out[11] = 0, 0
		binary.BigEndian.PutUint16(out[10:12], ipv4HdrChecksum(out[:ipHdrLen]))
	} else {
		binary.BigEndian.PutUint16(out[4:6], uint16(len(espPayload)))
		out[6] = 50 // IPPROTO_ESP
	}
	return out
}

// InboundFilter intercepts inbound inner IPv4/IPv6 ESP packets (NextHeader == 50 or IPv6 extension chain ending in 50)
// from P-CSCF carrying our UE SPIs (client.SPIC or client.SPIS) and unwraps them back to standard TCP/UDP packets!
func (e *Engine) InboundFilter(rawIP []byte) []byte {
	if len(rawIP) < 20 {
		return rawIP
	}
	ver := rawIP[0] >> 4
	var ipHdrLen int
	var proto byte
	var nextHdrFieldOffset int
	var srcAddr netip.Addr

	switch ver {
	case 4:
		ipHdrLen = int(rawIP[0]&0x0F) * 4
		if len(rawIP) < ipHdrLen+20 {
			return rawIP
		}
		proto = rawIP[9]
		nextHdrFieldOffset = 9
		var b4 [4]byte
		copy(b4[:], rawIP[12:16])
		srcAddr = netip.AddrFrom4(b4)
		flagsOff := binary.BigEndian.Uint16(rawIP[6:8])
		if srcAddr == e.pcscfAddr && proto == 50 && (flagsOff&0x3FFF) != 0 {
			e.rxDropped.Add(1)
			e.getLogger().Warn("secagree inbound fragmented IPv4 ESP packet from P-CSCF",
				slog.Int("len", len(rawIP)),
				slog.Uint64("flags_off", uint64(flagsOff)),
			)
		}
	case 6:
		if len(rawIP) < 42 {
			return rawIP
		}
		var b16 [16]byte
		copy(b16[:], rawIP[8:24])
		srcAddr = netip.AddrFrom16(b16)
		proto = rawIP[6]
		nextHdrFieldOffset = 6
		ipHdrLen = 40
		// Walk IPv6 Hop-by-Hop / Routing / Destination Options extension headers if present before ESP (50)
		for (proto == 0 || proto == 43 || proto == 60) && ipHdrLen+8 <= len(rawIP) {
			nextHdrFieldOffset = ipHdrLen
			extLen := (int(rawIP[ipHdrLen+1]) + 1) * 8
			proto = rawIP[ipHdrLen]
			ipHdrLen += extLen
		}
		if srcAddr == e.pcscfAddr {
			if proto == 44 {
				fragNext := -1
				if ipHdrLen < len(rawIP) {
					fragNext = int(rawIP[ipHdrLen])
				}
				e.getLogger().Warn("secagree inbound fragmented IPv6 packet from P-CSCF (proto=44 before ESP; gVisor cannot decrypt ESP after reassembly)",
					slog.Int("len", len(rawIP)),
					slog.Int("frag_next_hdr", fragNext),
				)
			} else if (proto == 1 || proto == 58) && len(rawIP) >= ipHdrLen+2 {
				e.getLogger().Warn("secagree inbound ICMP/ICMPv6 from P-CSCF",
					slog.Int("proto", int(proto)),
					slog.Int("icmp_type", int(rawIP[ipHdrLen])),
					slog.Int("icmp_code", int(rawIP[ipHdrLen+1])),
					slog.Int("len", len(rawIP)),
				)
			} else if proto == 6 && len(rawIP) >= ipHdrLen+14 {
				srcPort := binary.BigEndian.Uint16(rawIP[ipHdrLen : ipHdrLen+2])
				dstPort := binary.BigEndian.Uint16(rawIP[ipHdrLen+2 : ipHdrLen+4])
				if srcPort != 5060 && dstPort != 5060 {
					e.getLogger().Warn("secagree inbound unencrypted TCP from P-CSCF on non-5060 port",
						slog.Int("src_port", int(srcPort)),
						slog.Int("dst_port", int(dstPort)),
						slog.String("flags", formatTCPFlags(rawIP[ipHdrLen+13])),
					)
				}
			}
		}
		if len(rawIP) < 60 {
			return rawIP
		}
	default:
		return rawIP
	}

	if proto != 50 || srcAddr != e.pcscfAddr {
		return rawIP
	}

	espPkt := rawIP[ipHdrLen:]
	if len(espPkt) < 4 {
		return rawIP
	}
	spi := binary.BigEndian.Uint32(espPkt[0:4])

	e.mu.RLock()
	active := e.active
	previous := e.previous
	e.mu.RUnlock()

	var matched *saPair
	for _, candidate := range []*saPair{active, previous} {
		if candidate == nil {
			continue
		}
		if spi == candidate.client.SPIS || spi == candidate.client.SPIC {
			matched = candidate
			break
		}
	}
	if matched == nil {
		e.rxDropped.Add(1)
		var ueSPIC, ueSPIS uint64
		if active != nil {
			ueSPIC = uint64(active.client.SPIC)
			ueSPIS = uint64(active.client.SPIS)
		}
		e.getLogger().Warn("secagree inbound ESP from P-CSCF has unknown SPI",
			slog.Uint64("rx_spi", uint64(spi)),
			slog.Uint64("ue_spi_c", ueSPIC),
			slog.Uint64("ue_spi_s", ueSPIS),
		)
		return rawIP
	}

	l4, nextHdr, err := matched.unwrapESPTransport(espPkt)
	if err != nil {
		e.rxDropped.Add(1)
		e.getLogger().Warn("secagree inbound ESP unwrap failed",
			slog.Uint64("rx_spi", uint64(spi)),
			slog.Int("len", len(espPkt)),
			slog.String("err", err.Error()),
		)
		return nil
	}
	e.rxUnwrapped.Add(1)
	if nextHdr == 6 && len(l4) >= 14 && (l4[13]&0x05) != 0 {
		e.getLogger().Debug("secagree inbound protected TCP FIN/RST from P-CSCF",
			slog.Int("src_port", int(binary.BigEndian.Uint16(l4[0:2]))),
			slog.Int("dst_port", int(binary.BigEndian.Uint16(l4[2:4]))),
			slog.String("flags", formatTCPFlags(l4[13])),
			slog.Uint64("rx_spi", uint64(spi)),
		)
	}

	out := make([]byte, ipHdrLen+len(l4))
	copy(out[:ipHdrLen], rawIP[:ipHdrLen])
	copy(out[ipHdrLen:], l4)

	if ver == 4 {
		binary.BigEndian.PutUint16(out[2:4], uint16(len(out)))
		out[nextHdrFieldOffset] = nextHdr
		out[10], out[11] = 0, 0
		binary.BigEndian.PutUint16(out[10:12], ipv4HdrChecksum(out[:ipHdrLen]))
	} else {
		binary.BigEndian.PutUint16(out[4:6], uint16(ipHdrLen-40+len(l4)))
		out[nextHdrFieldOffset] = nextHdr
	}
	return out
}

func (s *saPair) newHMAC() hash.Hash {
	if s.useSHA1 {
		return hmac.New(sha1.New, s.authKey)
	}
	return hmac.New(md5.New, s.authKey)
}

func (s *saPair) wrapESPTransport(spi, seq uint32, nextHdr byte, l4 []byte) ([]byte, error) {
	const icvLen = 12 // both hmac-sha-1-96 and hmac-md5-96 use 96-bit (12-byte) ICV
	if !s.useAES {
		// RFC 2410 ENCR_NULL: no IV! Alignment is 4 bytes for ESP trailer (PadLen + NextHeader).
		padLen := (4 - ((len(l4) + 2) % 4)) % 4
		bodyLen := len(l4) + padLen + 2
		out := make([]byte, 8+bodyLen+icvLen)
		binary.BigEndian.PutUint32(out[0:4], spi)
		binary.BigEndian.PutUint32(out[4:8], seq)
		copy(out[8:], l4)
		for i := 0; i < padLen; i++ {
			out[8+len(l4)+i] = byte(i + 1)
		}
		out[8+len(l4)+padLen] = byte(padLen)
		out[8+len(l4)+padLen+1] = nextHdr

		mac := s.newHMAC()
		mac.Write(out[:8+bodyLen])
		copy(out[8+bodyLen:], mac.Sum(nil)[:icvLen])
		return out, nil
	}

	// AES-CBC-128: 16-byte IV + 16-byte block alignment
	blk, err := aes.NewCipher(s.encKey)
	if err != nil {
		return nil, err
	}
	padLen := (16 - ((len(l4) + 2) % 16)) % 16
	plainLen := len(l4) + padLen + 2
	out := make([]byte, 8+16+plainLen+icvLen)
	binary.BigEndian.PutUint32(out[0:4], spi)
	binary.BigEndian.PutUint32(out[4:8], seq)
	iv := out[8:24]
	if _, err := rand.Read(iv); err != nil {
		return nil, err
	}
	plain := out[24 : 24+plainLen]
	copy(plain, l4)
	for i := 0; i < padLen; i++ {
		plain[len(l4)+i] = byte(i + 1)
	}
	plain[len(l4)+padLen] = byte(padLen)
	plain[len(l4)+padLen+1] = nextHdr
	cipher.NewCBCEncrypter(blk, iv).CryptBlocks(plain, plain)

	mac := s.newHMAC()
	mac.Write(out[:24+plainLen])
	copy(out[24+plainLen:], mac.Sum(nil)[:icvLen])
	return out, nil
}

func (s *saPair) unwrapESPTransport(espPkt []byte) ([]byte, byte, error) {
	const icvLen = 12
	if len(espPkt) < 8+2+icvLen {
		return nil, 0, fmt.Errorf("esp transport packet too short")
	}
	macEnd := len(espPkt) - icvLen
	mac := s.newHMAC()
	mac.Write(espPkt[:macEnd])
	if !hmac.Equal(mac.Sum(nil)[:icvLen], espPkt[macEnd:]) {
		return nil, 0, fmt.Errorf("esp transport ICV mismatch")
	}

	if !s.useAES {
		plain := espPkt[8:macEnd]
		if len(plain) < 2 {
			return nil, 0, fmt.Errorf("esp null payload too short")
		}
		padLen := int(plain[len(plain)-2])
		nextHdr := plain[len(plain)-1]
		if padLen+2 > len(plain) {
			return nil, 0, fmt.Errorf("invalid esp null padLen %d", padLen)
		}
		return append([]byte(nil), plain[:len(plain)-2-padLen]...), nextHdr, nil
	}

	if macEnd < 24+16 || (macEnd-24)%16 != 0 {
		return nil, 0, fmt.Errorf("esp aes ciphertext not block aligned")
	}
	blk, err := aes.NewCipher(s.encKey)
	if err != nil {
		return nil, 0, err
	}
	iv := espPkt[8:24]
	ciph := espPkt[24:macEnd]
	plain := make([]byte, len(ciph))
	cipher.NewCBCDecrypter(blk, iv).CryptBlocks(plain, ciph)

	padLen := int(plain[len(plain)-2])
	nextHdr := plain[len(plain)-1]
	if padLen+2 > len(plain) {
		return nil, 0, fmt.Errorf("invalid esp aes padLen %d", padLen)
	}
	return plain[:len(plain)-2-padLen], nextHdr, nil
}

func ipv4HdrChecksum(hdr []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(hdr); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(hdr[i : i+2]))
	}
	for (sum >> 16) != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
