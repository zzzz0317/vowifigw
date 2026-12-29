package socks5

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
)

const (
	socksVersion5 = 0x05

	authNoAuth   = 0x00
	authUserPass = 0x02
	authNoAccept = 0xFF

	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	dnsTypeA    uint16 = 1
	dnsTypeAAAA uint16 = 28

	defaultTimeout    = 8 * time.Second
	defaultProbeHost  = "one.one.one.one"
	udpProbeTimeout   = 2500 * time.Millisecond
	maxDNSNameJumps   = 16
	controlKeepAlive  = 15 * time.Second
	maxUDPPacketBytes = 65535
)

// ClientConfig holds normalized settings for dialing a SOCKS5 proxy.
type ClientConfig struct {
	Address   string
	Username  string
	Password  string
	RemoteDNS string
	IPFamily  string // "prefer_ipv4" | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
	Timeout   time.Duration
}

// FromConfig converts config.SOCKS5Config into a ClientConfig.
func FromConfig(c config.SOCKS5Config) ClientConfig {
	config.NormalizeSOCKS5(&c)
	return ClientConfig{
		Address:   c.Address,
		Username:  c.Username,
		Password:  c.Password,
		RemoteDNS: c.RemoteDNS,
		IPFamily:  c.IPFamily,
		Timeout:   defaultTimeout,
	}
}

// ProxyError indicates a SOCKS5 transport, handshake, authentication, or command failure.
type ProxyError struct {
	Msg string
	Err error
}

func (e *ProxyError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Msg, e.Err)
	}
	return e.Msg
}

func (e *ProxyError) Unwrap() error { return e.Err }

// DNSError indicates the SOCKS5 proxy reached DNS, but the domain itself could not be resolved to a usable IP.
type DNSError struct {
	Host string
	Msg  string
}

func (e *DNSError) Error() string {
	return fmt.Sprintf("resolve %s: %s", e.Host, e.Msg)
}

// DiagnosticResult summarizes a full VoWiFi-grade SOCKS5 connectivity test (TCP + Auth + Remote DNS + UDP ASSOCIATE + real UDP round-trip).
type DiagnosticResult struct {
	OK             bool     `json:"ok"`
	Address        string   `json:"address"`
	TargetHost     string   `json:"target_host"`
	TCPOK          bool     `json:"tcp_ok"`
	UDPAssociateOK bool     `json:"udp_associate_ok"`
	UDPRoundtripOK bool     `json:"udp_roundtrip_ok"`
	RelayAddr      string   `json:"relay_addr,omitempty"`
	ResolvedIPs    []string `json:"resolved_ips,omitempty"`
	DNSServerUsed  string   `json:"dns_server_used,omitempty"`
	LatencyMs      int64    `json:"latency_ms"`
	Message        string   `json:"message,omitempty"`
	Error          string   `json:"error,omitempty"`
}

func (c ClientConfig) timeout() time.Duration {
	if c.Timeout > 0 {
		return c.Timeout
	}
	return defaultTimeout
}

func (c ClientConfig) ipFamily() string {
	switch strings.ToLower(strings.TrimSpace(c.IPFamily)) {
	case "prefer_ipv6", "ipv4_only", "ipv6_only":
		return strings.ToLower(strings.TrimSpace(c.IPFamily))
	default:
		return "prefer_ipv4"
	}
}

func handshakeDeadline(ctx context.Context, timeout time.Duration) time.Time {
	dl := time.Now().Add(timeout)
	if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
		return ctxDL
	}
	return dl
}

func dialControl(ctx context.Context, cfg ClientConfig) (net.Conn, error) {
	addr := strings.TrimSpace(cfg.Address)
	if host, port, err := net.SplitHostPort(addr); addr == "" || err != nil || host == "" || port == "" {
		return nil, &ProxyError{Msg: fmt.Sprintf("invalid SOCKS5 proxy address (%q)", cfg.Address)}
	}
	if len(cfg.Username) > 255 || len(cfg.Password) > 255 {
		return nil, &ProxyError{Msg: "SOCKS5 username or password exceeds the 255-byte limit"}
	}

	timeout := cfg.timeout()
	dialer := net.Dialer{
		Timeout:   timeout,
		KeepAlive: controlKeepAlive,
	}
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, &ProxyError{Msg: fmt.Sprintf("cannot connect to SOCKS5 proxy %s", addr), Err: err}
	}
	if tc, ok := conn.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(controlKeepAlive)
	}
	_ = conn.SetDeadline(handshakeDeadline(ctx, timeout))

	hasCreds := cfg.Username != "" || cfg.Password != ""
	var greeting []byte
	if hasCreds {
		greeting = []byte{socksVersion5, 2, authNoAuth, authUserPass}
	} else {
		greeting = []byte{socksVersion5, 1, authNoAuth}
	}
	if _, err := conn.Write(greeting); err != nil {
		_ = conn.Close()
		return nil, &ProxyError{Msg: "failed to send SOCKS5 handshake", Err: err}
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		_ = conn.Close()
		return nil, &ProxyError{Msg: "failed to read SOCKS5 handshake response", Err: err}
	}
	if methodResp[0] != socksVersion5 {
		_ = conn.Close()
		return nil, &ProxyError{Msg: fmt.Sprintf("server is not a valid SOCKS5 endpoint (VER=0x%02x)", methodResp[0])}
	}

	switch methodResp[1] {
	case authNoAuth:
		// proceed
	case authUserPass:
		if !hasCreds {
			_ = conn.Close()
			return nil, &ProxyError{Msg: "SOCKS5 proxy requires username/password authentication, but no credentials were provided"}
		}
		req := make([]byte, 0, 3+len(cfg.Username)+len(cfg.Password))
		req = append(req, 0x01, byte(len(cfg.Username)))
		req = append(req, cfg.Username...)
		req = append(req, byte(len(cfg.Password)))
		req = append(req, cfg.Password...)
		if _, err := conn.Write(req); err != nil {
			_ = conn.Close()
			return nil, &ProxyError{Msg: "failed to send SOCKS5 auth request", Err: err}
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			_ = conn.Close()
			return nil, &ProxyError{Msg: "failed to read SOCKS5 auth response", Err: err}
		}
		if (authResp[0] != 0x01 && authResp[0] != socksVersion5) || authResp[1] != 0x00 {
			_ = conn.Close()
			return nil, &ProxyError{Msg: fmt.Sprintf("SOCKS5 username/password authentication failed (status=0x%02x)", authResp[1])}
		}
	case authNoAccept:
		_ = conn.Close()
		return nil, &ProxyError{Msg: "SOCKS5 proxy rejected all offered authentication methods (0xFF)"}
	default:
		_ = conn.Close()
		return nil, &ProxyError{Msg: fmt.Sprintf("SOCKS5 proxy selected an unsupported authentication method (0x%02x)", methodResp[1])}
	}

	return conn, nil
}

func appendSOCKS5Addr(dst []byte, host string, port uint16) ([]byte, error) {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		ip = ip.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			dst = append(dst, atypIPv4)
			dst = append(dst, a4[:]...)
		} else {
			a16 := ip.As16()
			dst = append(dst, atypIPv6)
			dst = append(dst, a16[:]...)
		}
	} else {
		if len(trimmed) == 0 || len(trimmed) > 255 {
			return nil, fmt.Errorf("invalid target host %q", host)
		}
		dst = append(dst, atypDomain, byte(len(trimmed)))
		dst = append(dst, trimmed...)
	}
	var pbuf [2]byte
	binary.BigEndian.PutUint16(pbuf[:], port)
	dst = append(dst, pbuf[:]...)
	return dst, nil
}

func repError(cmd, rep byte) error {
	if cmd == cmdUDPAssociate && rep == 0x07 {
		return &ProxyError{Msg: "SOCKS5 proxy does not support UDP forwarding (UDP ASSOCIATE rejected, REP=0x07)"}
	}
	var desc string
	switch rep {
	case 0x01:
		desc = "general SOCKS server failure"
	case 0x02:
		desc = "connection not allowed by ruleset"
	case 0x03:
		desc = "network unreachable"
	case 0x04:
		desc = "host unreachable"
	case 0x05:
		desc = "connection refused"
	case 0x06:
		desc = "TTL expired"
	case 0x07:
		desc = "command not supported"
	case 0x08:
		desc = "address type not supported"
	default:
		desc = fmt.Sprintf("unknown error 0x%02x", rep)
	}
	return &ProxyError{Msg: fmt.Sprintf("SOCKS5 command failed (%s, REP=0x%02x)", desc, rep)}
}

func readReplyAddr(r io.Reader, cmd byte) (net.IP, string, uint16, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, "", 0, &ProxyError{Msg: "failed to read SOCKS5 command response", Err: err}
	}
	if hdr[0] != socksVersion5 {
		return nil, "", 0, &ProxyError{Msg: fmt.Sprintf("bad SOCKS5 response version (VER=0x%02x)", hdr[0])}
	}
	if hdr[1] != 0x00 {
		return nil, "", 0, repError(cmd, hdr[1])
	}

	var ip net.IP
	var host string
	switch hdr[3] {
	case atypIPv4:
		var b4 [4]byte
		if _, err := io.ReadFull(r, b4[:]); err != nil {
			return nil, "", 0, &ProxyError{Msg: "failed to read SOCKS5 IPv4 BND.ADDR", Err: err}
		}
		ip = net.IP(append([]byte(nil), b4[:]...))
	case atypIPv6:
		var b16 [16]byte
		if _, err := io.ReadFull(r, b16[:]); err != nil {
			return nil, "", 0, &ProxyError{Msg: "failed to read SOCKS5 IPv6 BND.ADDR", Err: err}
		}
		ip = net.IP(append([]byte(nil), b16[:]...))
	case atypDomain:
		var lbuf [1]byte
		if _, err := io.ReadFull(r, lbuf[:]); err != nil {
			return nil, "", 0, &ProxyError{Msg: "failed to read SOCKS5 domain length", Err: err}
		}
		dbuf := make([]byte, int(lbuf[0]))
		if _, err := io.ReadFull(r, dbuf); err != nil {
			return nil, "", 0, &ProxyError{Msg: "failed to read SOCKS5 domain BND.ADDR", Err: err}
		}
		host = string(dbuf)
		if parsed := net.ParseIP(host); parsed != nil {
			ip = parsed
		}
	default:
		return nil, "", 0, &ProxyError{Msg: fmt.Sprintf("SOCKS5 response contains unsupported ATYP (0x%02x)", hdr[3])}
	}

	var pbuf [2]byte
	if _, err := io.ReadFull(r, pbuf[:]); err != nil {
		return nil, "", 0, &ProxyError{Msg: "failed to read SOCKS5 BND.PORT", Err: err}
	}
	port := binary.BigEndian.Uint16(pbuf[:])
	return ip, host, port, nil
}

// DialTCP opens a TCP stream to targetHostPort through the SOCKS5 proxy (CONNECT, CMD=0x01).
func DialTCP(ctx context.Context, cfg ClientConfig, targetHostPort string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(strings.TrimSpace(targetHostPort))
	if err != nil {
		return nil, &ProxyError{Msg: fmt.Sprintf("invalid target address format (%q)", targetHostPort), Err: err}
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, &ProxyError{Msg: fmt.Sprintf("invalid target port (%q)", portStr)}
	}

	conn, err := dialControl(ctx, cfg)
	if err != nil {
		return nil, err
	}

	req := make([]byte, 0, 24+len(host))
	req = append(req, socksVersion5, cmdConnect, 0x00)
	req, err = appendSOCKS5Addr(req, host, uint16(portNum))
	if err != nil {
		_ = conn.Close()
		return nil, &ProxyError{Msg: "failed to build SOCKS5 CONNECT request", Err: err}
	}
	if _, err := conn.Write(req); err != nil {
		_ = conn.Close()
		return nil, &ProxyError{Msg: "failed to send SOCKS5 CONNECT request", Err: err}
	}
	if _, _, _, err := readReplyAddr(conn, cmdConnect); err != nil {
		_ = conn.Close()
		return nil, err
	}
	// Clear handshake deadline so subsequent stream IO is controlled by caller deadlines.
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

// PacketConn implements net.PacketConn over an RFC 1928 SOCKS5 UDP ASSOCIATE relay.
// It supports both IPv4 and IPv6 inner target addresses independently of the outer relay family.
type PacketConn struct {
	tcpConn   net.Conn
	udpConn   *net.UDPConn
	relayAddr *net.UDPAddr
	relayIP   netip.Addr
	relayPort int

	closeOnce sync.Once
	closed    atomic.Bool
	closeErr  error
	readPool  sync.Pool
}

// DialUDPAssociate negotiates an RFC 1928 UDP ASSOCIATE relay and returns a net.PacketConn.
// Closing the TCP control connection on the server side immediately closes this PacketConn.
func DialUDPAssociate(ctx context.Context, cfg ClientConfig) (*PacketConn, error) {
	tcpConn, err := dialControl(ctx, cfg)
	if err != nil {
		return nil, err
	}

	proxyTCPAddr, ok := tcpConn.RemoteAddr().(*net.TCPAddr)
	if !ok || proxyTCPAddr == nil {
		_ = tcpConn.Close()
		return nil, &ProxyError{Msg: "cannot get SOCKS5 proxy remote TCP address"}
	}
	proxyIP, ok := netip.AddrFromSlice(proxyTCPAddr.IP)
	if !ok {
		_ = tcpConn.Close()
		return nil, &ProxyError{Msg: "invalid SOCKS5 proxy remote IP"}
	}
	proxyIP = proxyIP.Unmap()

	reqHost := "0.0.0.0"
	if proxyIP.Is6() {
		reqHost = "::"
	}
	req := make([]byte, 0, 22)
	req = append(req, socksVersion5, cmdUDPAssociate, 0x00)
	req, err = appendSOCKS5Addr(req, reqHost, 0)
	if err != nil {
		_ = tcpConn.Close()
		return nil, &ProxyError{Msg: "failed to build SOCKS5 UDP ASSOCIATE request", Err: err}
	}
	if _, err := tcpConn.Write(req); err != nil {
		_ = tcpConn.Close()
		return nil, &ProxyError{Msg: "failed to send SOCKS5 UDP ASSOCIATE request", Err: err}
	}

	bndIP, bndHost, bndPort, err := readReplyAddr(tcpConn, cmdUDPAssociate)
	if err != nil {
		_ = tcpConn.Close()
		return nil, err
	}
	if bndPort == 0 {
		_ = tcpConn.Close()
		return nil, &ProxyError{Msg: "SOCKS5 UDP ASSOCIATE returned invalid port 0"}
	}

	var relayIP netip.Addr
	if bndIP != nil {
		if a, ok := netip.AddrFromSlice(bndIP); ok {
			relayIP = a.Unmap()
		}
	} else if bndHost != "" {
		if a, perr := netip.ParseAddr(bndHost); perr == nil {
			relayIP = a.Unmap()
		}
	}
	if !relayIP.IsValid() || relayIP.IsUnspecified() || (!proxyIP.IsLoopback() && relayIP.IsLoopback()) {
		relayIP = proxyIP
	}

	// Clear handshake deadline so the idle TCP control channel stays alive for the whole tunnel lifetime.
	_ = tcpConn.SetDeadline(time.Time{})

	bindNet := "udp4"
	if relayIP.Is6() {
		bindNet = "udp6"
	}
	udpConn, err := net.ListenUDP(bindNet, nil)
	if err != nil {
		_ = tcpConn.Close()
		return nil, &ProxyError{Msg: fmt.Sprintf("failed to bind local %s socket", bindNet), Err: err}
	}

	relayAddr := &net.UDPAddr{
		IP:   net.IP(relayIP.AsSlice()),
		Port: int(bndPort),
	}
	pc := &PacketConn{
		tcpConn:   tcpConn,
		udpConn:   udpConn,
		relayAddr: relayAddr,
		relayIP:   relayIP,
		relayPort: int(bndPort),
		readPool: sync.Pool{
			New: func() any {
				b := make([]byte, maxUDPPacketBytes)
				return &b
			},
		},
	}

	// Per RFC 1928 §7, UDP association terminates when the TCP control connection closes.
	go pc.watchControl()

	return pc, nil
}

func (pc *PacketConn) watchControl() {
	var scratch [64]byte
	for {
		_, err := pc.tcpConn.Read(scratch[:])
		if err != nil {
			_ = pc.Close()
			return
		}
	}
}

// RelayAddr returns the resolved SOCKS5 UDP relay endpoint.
func (pc *PacketConn) RelayAddr() *net.UDPAddr {
	if pc.relayAddr == nil {
		return nil
	}
	ipCopy := make(net.IP, len(pc.relayAddr.IP))
	copy(ipCopy, pc.relayAddr.IP)
	return &net.UDPAddr{IP: ipCopy, Port: pc.relayAddr.Port, Zone: pc.relayAddr.Zone}
}

func (pc *PacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if pc.closed.Load() {
		return 0, net.ErrClosed
	}
	host, port, err := extractAddrPort(addr)
	if err != nil {
		return 0, err
	}
	header := make([]byte, 0, 22+len(p))
	header = append(header, 0x00, 0x00, 0x00) // RSV(2) + FRAG(1)=0
	header, err = appendSOCKS5Addr(header, host, port)
	if err != nil {
		return 0, err
	}
	header = append(header, p...)
	if _, err := pc.udpConn.WriteToUDP(header, pc.relayAddr); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (pc *PacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	bufPtr := pc.readPool.Get().(*[]byte)
	buf := *bufPtr
	defer pc.readPool.Put(bufPtr)

	for {
		n, from, err := pc.udpConn.ReadFromUDP(buf)
		if err != nil {
			return 0, nil, err
		}
		if from == nil || from.Port != pc.relayPort {
			continue
		}
		fromIP, ok := netip.AddrFromSlice(from.IP)
		if !ok || fromIP.Unmap() != pc.relayIP {
			continue
		}
		if n < 4 || buf[0] != 0x00 || buf[1] != 0x00 || buf[2] != 0x00 {
			continue
		}

		atyp := buf[3]
		off := 4
		var srcIP net.IP
		switch atyp {
		case atypIPv4:
			if n < off+4+2 {
				continue
			}
			srcIP = net.IP(append([]byte(nil), buf[off:off+4]...))
			off += 4
		case atypIPv6:
			if n < off+16+2 {
				continue
			}
			srcIP = net.IP(append([]byte(nil), buf[off:off+16]...))
			off += 16
		case atypDomain:
			if n < off+1 {
				continue
			}
			dlen := int(buf[off])
			off++
			if n < off+dlen+2 {
				continue
			}
			domain := string(buf[off : off+dlen])
			off += dlen
			if parsed := net.ParseIP(domain); parsed != nil {
				srcIP = parsed
			}
		default:
			continue
		}

		srcPort := int(binary.BigEndian.Uint16(buf[off : off+2]))
		off += 2

		copied := copy(p, buf[off:n])
		return copied, &net.UDPAddr{IP: srcIP, Port: srcPort}, nil
	}
}

func (pc *PacketConn) Close() error {
	pc.closeOnce.Do(func() {
		pc.closed.Store(true)
		err1 := pc.udpConn.Close()
		err2 := pc.tcpConn.Close()
		if err1 != nil {
			pc.closeErr = err1
		} else {
			pc.closeErr = err2
		}
	})
	return pc.closeErr
}

func (pc *PacketConn) LocalAddr() net.Addr                { return pc.udpConn.LocalAddr() }
func (pc *PacketConn) SetDeadline(t time.Time) error      { return pc.udpConn.SetDeadline(t) }
func (pc *PacketConn) SetReadDeadline(t time.Time) error  { return pc.udpConn.SetReadDeadline(t) }
func (pc *PacketConn) SetWriteDeadline(t time.Time) error { return pc.udpConn.SetWriteDeadline(t) }

func extractAddrPort(addr net.Addr) (string, uint16, error) {
	if ua, ok := addr.(*net.UDPAddr); ok && ua != nil {
		if ua.Port <= 0 || ua.Port > 65535 {
			return "", 0, fmt.Errorf("invalid UDP port %d", ua.Port)
		}
		return ua.IP.String(), uint16(ua.Port), nil
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return "", 0, err
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return "", 0, fmt.Errorf("invalid UDP port %q", portStr)
	}
	return host, uint16(portNum), nil
}

func dnsServersForConfig(cfg ClientConfig) []string {
	if rd := strings.TrimSpace(cfg.RemoteDNS); rd != "" {
		if _, _, err := net.SplitHostPort(rd); err != nil {
			rd = net.JoinHostPort(strings.Trim(rd, "[]"), "53")
		}
		return []string{rd}
	}
	switch cfg.ipFamily() {
	case "ipv6_only", "prefer_ipv6":
		return []string{
			"[2606:4700:4700::1111]:53",
			"[2001:4860:4860::8888]:53",
			"8.8.8.8:53",
			"1.1.1.1:53",
		}
	default:
		return []string{
			"8.8.8.8:53",
			"1.1.1.1:53",
		}
	}
}

func dnsQueryTypes(ipFamily string) []uint16 {
	switch ipFamily {
	case "ipv4_only":
		return []uint16{dnsTypeA}
	case "ipv6_only":
		return []uint16{dnsTypeAAAA}
	case "prefer_ipv6":
		return []uint16{dnsTypeAAAA, dnsTypeA}
	default:
		return []uint16{dnsTypeA, dnsTypeAAAA}
	}
}

func ipMatchesFamily(ip netip.Addr, ipFamily string) bool {
	switch ipFamily {
	case "ipv4_only":
		return ip.Is4()
	case "ipv6_only":
		return ip.Is6()
	default:
		return true
	}
}

// ResolveHost resolves host through the SOCKS5 proxy using RFC 1035 DNS-over-TCP.
// Transport/proxy errors are returned as *ProxyError; DNS NXDOMAIN/empty answers as *DNSError.
func ResolveHost(ctx context.Context, cfg ClientConfig, host string) (netip.Addr, []netip.Addr, error) {
	chosen, all, _, err := resolveHostWithServer(ctx, cfg, host)
	return chosen, all, err
}

func resolveHostWithServer(ctx context.Context, cfg ClientConfig, host string) (netip.Addr, []netip.Addr, string, error) {
	trimmed := strings.Trim(strings.TrimSpace(host), "[]")
	fam := cfg.ipFamily()
	if ip, err := netip.ParseAddr(trimmed); err == nil {
		ip = ip.Unmap()
		if !ipMatchesFamily(ip, fam) {
			return netip.Addr{}, nil, "", &DNSError{Host: host, Msg: fmt.Sprintf("IP %s does not match outer address family policy %s", ip, fam)}
		}
		return ip, []netip.Addr{ip}, "", nil
	}

	qtypes := dnsQueryTypes(fam)
	servers := dnsServersForConfig(cfg)
	var lastProxyErr error
	var lastDNSErr error

	for _, srv := range servers {
		if ctx.Err() != nil {
			return netip.Addr{}, nil, "", &ProxyError{Msg: "remote DNS resolution timed out or was canceled", Err: ctx.Err()}
		}

		conn, err := DialTCP(ctx, cfg, srv)
		if err != nil {
			lastProxyErr = err
			// Fail immediately when the proxy itself is unreachable or rejects auth.
			var pe *ProxyError
			if errors.As(err, &pe) && !strings.Contains(pe.Msg, "command failed") {
				return netip.Addr{}, nil, "", err
			}
			continue
		}

		_ = conn.SetDeadline(handshakeDeadline(ctx, cfg.timeout()))
		var collected []netip.Addr
		gotAnyReply := false
		for _, qt := range qtypes {
			ips, rcode, qerr := queryDNSOverTCP(conn, trimmed, qt)
			if qerr != nil {
				lastProxyErr = &ProxyError{Msg: fmt.Sprintf("remote DNS-over-TCP query via %s failed", srv), Err: qerr}
				continue
			}
			gotAnyReply = true
			if rcode == 0 {
				collected = append(collected, ips...)
			} else if rcode == 3 {
				lastDNSErr = &DNSError{Host: host, Msg: fmt.Sprintf("DNS NXDOMAIN (server %s)", srv)}
			} else {
				lastDNSErr = &DNSError{Host: host, Msg: fmt.Sprintf("DNS returned error RCODE=%d (server %s)", rcode, srv)}
			}
		}
		_ = conn.Close()

		if len(collected) > 0 {
			return collected[0], collected, srv, nil
		}
		if gotAnyReply {
			if lastDNSErr == nil {
				lastDNSErr = &DNSError{Host: host, Msg: fmt.Sprintf("no DNS record matching policy %s found (server %s)", fam, srv)}
			}
			return netip.Addr{}, nil, srv, lastDNSErr
		}
	}

	if lastDNSErr != nil {
		return netip.Addr{}, nil, "", lastDNSErr
	}
	if lastProxyErr != nil {
		return netip.Addr{}, nil, "", lastProxyErr
	}
	return netip.Addr{}, nil, "", &ProxyError{Msg: "no remote DNS server available"}
}

func queryDNSOverTCP(conn net.Conn, host string, qtype uint16) ([]netip.Addr, byte, error) {
	txID := randomUint16()
	query, err := encodeDNSQuery(txID, host, qtype)
	if err != nil {
		return nil, 0, err
	}
	frame := make([]byte, 2+len(query))
	binary.BigEndian.PutUint16(frame[0:2], uint16(len(query)))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return nil, 0, err
	}

	var lenBuf [2]byte
	if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
		return nil, 0, err
	}
	respLen := int(binary.BigEndian.Uint16(lenBuf[:]))
	if respLen < 12 {
		return nil, 0, fmt.Errorf("DNS response too short (%d bytes)", respLen)
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return nil, 0, err
	}
	return parseDNSAddresses(resp, txID, qtype)
}

func randomUint16() uint16 {
	var b [2]byte
	_, _ = rand.Read(b[:])
	return binary.BigEndian.Uint16(b[:])
}

func encodeDNSQuery(txID uint16, host string, qtype uint16) ([]byte, error) {
	h := strings.TrimSuffix(strings.TrimSpace(host), ".")
	if h == "" {
		return nil, fmt.Errorf("empty DNS hostname")
	}
	labels := strings.Split(h, ".")
	buf := make([]byte, 12, 16+len(h)+5)
	binary.BigEndian.PutUint16(buf[0:2], txID)
	binary.BigEndian.PutUint16(buf[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(buf[4:6], 1)      // QDCOUNT=1

	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 {
			return nil, fmt.Errorf("invalid DNS label %q", lbl)
		}
		buf = append(buf, byte(len(lbl)))
		buf = append(buf, lbl...)
	}
	buf = append(buf, 0x00)
	var tail [4]byte
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	buf = append(buf, tail[:]...)
	return buf, nil
}

func skipDNSName(pkt []byte, off int) (int, error) {
	jumps := 0
	for {
		if off >= len(pkt) {
			return 0, fmt.Errorf("truncated DNS name")
		}
		b := pkt[off]
		if b == 0 {
			return off + 1, nil
		}
		if (b & 0xC0) == 0xC0 {
			if off+1 >= len(pkt) {
				return 0, fmt.Errorf("truncated DNS pointer")
			}
			jumps++
			if jumps > maxDNSNameJumps {
				return 0, fmt.Errorf("too many DNS compression pointers")
			}
			return off + 2, nil
		}
		if (b & 0xC0) != 0 {
			return 0, fmt.Errorf("invalid DNS label prefix 0x%02x", b)
		}
		off += 1 + int(b)
		if off > len(pkt) {
			return 0, fmt.Errorf("DNS label out of bounds")
		}
	}
}

func parseDNSAddresses(pkt []byte, expectedTxID, wantType uint16) ([]netip.Addr, byte, error) {
	if len(pkt) < 12 {
		return nil, 0, fmt.Errorf("DNS packet shorter than 12 bytes")
	}
	if binary.BigEndian.Uint16(pkt[0:2]) != expectedTxID {
		return nil, 0, fmt.Errorf("DNS transaction ID mismatch")
	}
	if (pkt[2] & 0x80) == 0 {
		return nil, 0, fmt.Errorf("DNS packet is not a response")
	}
	rcode := pkt[3] & 0x0F
	qdCount := int(binary.BigEndian.Uint16(pkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(pkt[6:8]))

	off := 12
	for i := 0; i < qdCount; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil {
			return nil, rcode, err
		}
		if off+4 > len(pkt) {
			return nil, rcode, fmt.Errorf("truncated DNS question")
		}
		off += 4
	}

	var ips []netip.Addr
	for i := 0; i < anCount; i++ {
		var err error
		off, err = skipDNSName(pkt, off)
		if err != nil {
			break
		}
		if off+10 > len(pkt) {
			break
		}
		rrType := binary.BigEndian.Uint16(pkt[off : off+2])
		rrClass := binary.BigEndian.Uint16(pkt[off+2 : off+4])
		rdLen := int(binary.BigEndian.Uint16(pkt[off+8 : off+10]))
		off += 10
		if off+rdLen > len(pkt) {
			break
		}
		rdata := pkt[off : off+rdLen]
		off += rdLen

		if rrClass != 1 || rrType != wantType {
			continue
		}
		if rrType == dnsTypeA && rdLen == 4 {
			var b4 [4]byte
			copy(b4[:], rdata)
			ips = append(ips, netip.AddrFrom4(b4))
		} else if rrType == dnsTypeAAAA && rdLen == 16 {
			var b16 [16]byte
			copy(b16[:], rdata)
			ips = append(ips, netip.AddrFrom16(b16))
		}
	}
	return ips, rcode, nil
}

// TestConnectivity performs a VoWiFi-grade SOCKS5 check:
//  1. TCP handshake + RFC 1929 auth + remote DNS-over-TCP resolution of targetHost (or control check for IP literal).
//  2. RFC 1928 UDP ASSOCIATE negotiation.
//  3. Real UDP DNS query round-trip through the negotiated UDP relay.
func TestConnectivity(ctx context.Context, cfg ClientConfig, targetHost string) DiagnosticResult {
	return TestConnectivityLang(ctx, cfg, targetHost, "zh-CN")
}

// TestConnectivityLang is TestConnectivity with messages localized ("en" or "zh-CN").
func TestConnectivityLang(ctx context.Context, cfg ClientConfig, targetHost, lang string) DiagnosticResult {
	tr := func(en, zh string) string {
		if lang == "zh-CN" {
			return zh
		}
		return en
	}
	start := time.Now()
	target := strings.TrimSpace(targetHost)
	if target == "" {
		target = defaultProbeHost
	}
	res := DiagnosticResult{
		Address:    strings.TrimSpace(cfg.Address),
		TargetHost: target,
	}

	_, isLiteralErr := netip.ParseAddr(strings.Trim(target, "[]"))
	isIPLiteral := isLiteralErr == nil

	var dnsErr error
	if isIPLiteral {
		conn, err := dialControl(ctx, cfg)
		if err != nil {
			res.Error = err.Error()
			res.LatencyMs = time.Since(start).Milliseconds()
			return res
		}
		_ = conn.Close()
		res.TCPOK = true
		ip, _ := netip.ParseAddr(strings.Trim(target, "[]"))
		res.ResolvedIPs = []string{ip.Unmap().String()}
	} else {
		_, ips, srvUsed, err := resolveHostWithServer(ctx, cfg, target)
		if err != nil {
			var de *DNSError
			if errors.As(err, &de) {
				res.TCPOK = true
				res.DNSServerUsed = srvUsed
				dnsErr = err
			} else {
				res.Error = err.Error()
				res.LatencyMs = time.Since(start).Milliseconds()
				return res
			}
		} else {
			res.TCPOK = true
			res.DNSServerUsed = srvUsed
			for _, ip := range ips {
				res.ResolvedIPs = append(res.ResolvedIPs, ip.String())
			}
		}
	}

	// Step 2: Negotiate UDP ASSOCIATE
	pc, err := DialUDPAssociate(ctx, cfg)
	if err != nil {
		res.Error = err.Error()
		res.LatencyMs = time.Since(start).Milliseconds()
		return res
	}
	defer pc.Close()
	res.UDPAssociateOK = true
	if ra := pc.RelayAddr(); ra != nil {
		res.RelayAddr = ra.String()
	}

	// Step 3: Real UDP round-trip probe (DNS over UDP through the relay)
	probeHost := defaultProbeHost
	if !isIPLiteral && dnsErr == nil {
		probeHost = target
	}
	qtype := dnsQueryTypes(cfg.ipFamily())[0]

	servers := dnsServersForConfig(cfg)
	type udpTarget struct {
		label string
		addr  *net.UDPAddr
	}
	var targets []udpTarget
	for _, s := range servers {
		h, pStr, splitErr := net.SplitHostPort(s)
		if splitErr != nil {
			continue
		}
		pNum, pErr := strconv.Atoi(pStr)
		if pErr != nil {
			continue
		}
		ip := net.ParseIP(strings.Trim(h, "[]"))
		if ip == nil {
			continue
		}
		targets = append(targets, udpTarget{label: s, addr: &net.UDPAddr{IP: ip, Port: pNum}})
		if len(targets) >= 2 {
			break
		}
	}
	if len(targets) == 1 {
		targets = append(targets, targets[0])
	}

	var replyBuf [1500]byte
	for _, tgt := range targets {
		if ctx.Err() != nil {
			break
		}
		txID := randomUint16()
		qPkt, qErr := encodeDNSQuery(txID, probeHost, qtype)
		if qErr != nil {
			continue
		}
		dl := time.Now().Add(udpProbeTimeout)
		if ctxDL, ok := ctx.Deadline(); ok && ctxDL.Before(dl) {
			dl = ctxDL
		}
		_ = pc.SetDeadline(dl)
		if _, werr := pc.WriteTo(qPkt, tgt.addr); werr != nil {
			continue
		}
		n, _, rerr := pc.ReadFrom(replyBuf[:])
		if rerr != nil {
			continue
		}
		if n >= 12 && binary.BigEndian.Uint16(replyBuf[0:2]) == txID && (replyBuf[2]&0x80) != 0 {
			res.UDPRoundtripOK = true
			if res.DNSServerUsed == "" {
				res.DNSServerUsed = tgt.label
			}
			break
		}
	}

	res.LatencyMs = time.Since(start).Milliseconds()

	if !res.UDPRoundtripOK {
		if ctx.Err() != nil {
			res.Error = fmt.Sprintf(tr("UDP probe timed out or was canceled (relay %s): %v", "UDP 探测超时或已取消 (中继 %s): %v"), res.RelayAddr, ctx.Err())
		} else {
			res.Error = fmt.Sprintf(tr("UDP ASSOCIATE established (relay %s), but the UDP round-trip probe timed out; check the proxy server's UDP firewall/port forwarding and upstream network", "UDP ASSOCIATE 已建立 (中继 %s)，但 UDP 往返探测超时；请检查代理服务端 UDP 防火墙/端口转发及外层网络"), res.RelayAddr)
		}
		return res
	}

	if dnsErr != nil {
		res.OK = false
		res.Error = fmt.Sprintf(tr("Proxy TCP and UDP forwarding work (latency %dms), but resolving target %s failed: %v", "代理 TCP 与 UDP 转发均正常 (延迟 %dms)，但目标域名 %s 解析失败: %v"), res.LatencyMs, target, dnsErr)
		return res
	}

	res.OK = true
	res.Message = fmt.Sprintf(tr("SOCKS5 TCP and UDP forwarding both work (relay %s, latency %dms)", "SOCKS5 TCP 与 UDP 转发均正常 (中继 %s，延迟 %dms)"), res.RelayAddr, res.LatencyMs)
	return res
}
