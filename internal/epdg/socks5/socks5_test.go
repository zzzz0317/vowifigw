package socks5_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/epdg/socks5"
)

type mockSOCKS5 struct {
	ln           net.Listener
	addr         string
	user         string
	pass         string
	rejectUDP    bool
	returnZeroIP bool
	udpPackets   atomic.Int64

	dnsRecords map[string]struct {
		v4 []netip.Addr
		v6 []netip.Addr
	}
	tcpDNSAddr string
	udpDNSAddr *net.UDPAddr

	mu          sync.Mutex
	ctrlConns   []net.Conn
	udpRelays   []*net.UDPConn
	dnsTCPClose func()
	dnsUDPClose func()
}

func startMockSOCKS5(t *testing.T, opts func(*mockSOCKS5)) *mockSOCKS5 {
	t.Helper()
	m := &mockSOCKS5{
		dnsRecords: make(map[string]struct {
			v4 []netip.Addr
			v6 []netip.Addr
		}),
	}
	if opts != nil {
		opts(m)
	}
	m.startMockDNS(t)

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	m.ln = ln
	m.addr = ln.Addr().String()
	go m.acceptLoop()
	t.Cleanup(m.Close)
	return m
}

func (m *mockSOCKS5) startMockDNS(t *testing.T) {
	t.Helper()
	tcpLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock dns tcp: %v", err)
	}
	m.tcpDNSAddr = tcpLn.Addr().String()
	m.dnsTCPClose = func() { _ = tcpLn.Close() }
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				for {
					var lb [2]byte
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					ql := int(binary.BigEndian.Uint16(lb[:]))
					q := make([]byte, ql)
					if _, err := io.ReadFull(conn, q); err != nil {
						return
					}
					resp := m.buildDNSReply(q)
					out := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
					copy(out[2:], resp)
					_, _ = conn.Write(out)
				}
			}(c)
		}
	}()

	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen mock dns udp: %v", err)
	}
	m.udpDNSAddr = udpConn.LocalAddr().(*net.UDPAddr)
	m.dnsUDPClose = func() { _ = udpConn.Close() }
	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			resp := m.buildDNSReply(buf[:n])
			_, _ = udpConn.WriteToUDP(resp, raddr)
		}
	}()
}

func (m *mockSOCKS5) buildDNSReply(q []byte) []byte {
	if len(q) < 12 {
		return nil
	}
	txID := q[0:2]
	off := 12
	var labels []string
	for off < len(q) && q[off] != 0 {
		l := int(q[off])
		off++
		if off+l > len(q) {
			return nil
		}
		labels = append(labels, string(q[off:off+l]))
		off += l
	}
	if off+5 > len(q) {
		return nil
	}
	qEnd := off + 5
	qtype := binary.BigEndian.Uint16(q[off+1 : off+3])
	host := strings.ToLower(strings.Join(labels, "."))

	rec, ok := m.dnsRecords[host]
	var answers [][]byte
	rcode := byte(0)
	if !ok {
		rcode = 3 // NXDOMAIN
	} else if qtype == 1 {
		for _, ip := range rec.v4 {
			a4 := ip.As4()
			rr := []byte{0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, a4[0], a4[1], a4[2], a4[3]}
			answers = append(answers, rr)
		}
	} else if qtype == 28 {
		for _, ip := range rec.v6 {
			a16 := ip.As16()
			rr := []byte{0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0, 0, 0, 60, 0, 16}
			rr = append(rr, a16[:]...)
			answers = append(answers, rr)
		}
	}

	var out bytes.Buffer
	out.Write(txID)
	out.Write([]byte{0x81, 0x80 | rcode})
	var counts [8]byte
	binary.BigEndian.PutUint16(counts[0:2], 1)
	binary.BigEndian.PutUint16(counts[2:4], uint16(len(answers)))
	out.Write(counts[:])
	out.Write(q[12:qEnd])
	for _, a := range answers {
		out.Write(a)
	}
	return out.Bytes()
}

func (m *mockSOCKS5) Close() {
	_ = m.ln.Close()
	if m.dnsTCPClose != nil {
		m.dnsTCPClose()
	}
	if m.dnsUDPClose != nil {
		m.dnsUDPClose()
	}
	m.mu.Lock()
	for _, c := range m.ctrlConns {
		_ = c.Close()
	}
	for _, u := range m.udpRelays {
		_ = u.Close()
	}
	m.mu.Unlock()
}

func (m *mockSOCKS5) closeControlConns() {
	m.mu.Lock()
	for _, c := range m.ctrlConns {
		_ = c.Close()
	}
	m.ctrlConns = nil
	m.mu.Unlock()
}

func (m *mockSOCKS5) acceptLoop() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		m.mu.Lock()
		m.ctrlConns = append(m.ctrlConns, c)
		m.mu.Unlock()
		go m.handleClient(c)
	}
}

func (m *mockSOCKS5) handleClient(c net.Conn) {
	defer c.Close()
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	needAuth := m.user != "" || m.pass != ""
	if needAuth {
		hasUP := false
		for _, mt := range methods {
			if mt == 0x02 {
				hasUP = true
			}
		}
		if !hasUP {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})
		var uHdr [2]byte
		if _, err := io.ReadFull(c, uHdr[:]); err != nil || uHdr[0] != 0x01 {
			return
		}
		u := make([]byte, int(uHdr[1]))
		if _, err := io.ReadFull(c, u); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(c, pLen[:]); err != nil {
			return
		}
		p := make([]byte, int(pLen[0]))
		if _, err := io.ReadFull(c, p); err != nil {
			return
		}
		if string(u) != m.user || string(p) != m.pass {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	host, port, err := readSocksTarget(c, req[3])
	if err != nil {
		return
	}

	switch req[1] {
	case 0x01: // CONNECT
		target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconvItoa(port)), 3*time.Second)
		if err != nil {
			_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		defer target.Close()
		_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
		done := make(chan struct{})
		go func() {
			_, _ = io.Copy(target, c)
			close(done)
		}()
		_, _ = io.Copy(c, target)
		<-done

	case 0x03: // UDP ASSOCIATE
		if m.rejectUDP {
			_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
		if err != nil {
			return
		}
		m.mu.Lock()
		m.udpRelays = append(m.udpRelays, relay)
		m.mu.Unlock()
		defer relay.Close()

		rPort := uint16(relay.LocalAddr().(*net.UDPAddr).Port)
		ip4 := []byte{127, 0, 0, 1}
		if m.returnZeroIP {
			ip4 = []byte{0, 0, 0, 0}
		}
		resp := []byte{0x05, 0x00, 0x00, 0x01, ip4[0], ip4[1], ip4[2], ip4[3], byte(rPort >> 8), byte(rPort)}
		_, _ = c.Write(resp)

		stopRelay := make(chan struct{})
		go m.runUDPRelay(relay, stopRelay)
		var buf [16]byte
		for {
			if _, err := c.Read(buf[:]); err != nil {
				close(stopRelay)
				return
			}
		}
	}
}

func (m *mockSOCKS5) runUDPRelay(relay *net.UDPConn, stop <-chan struct{}) {
	buf := make([]byte, 65535)
	for {
		n, clientAddr, err := relay.ReadFromUDP(buf)
		if err != nil {
			return
		}
		select {
		case <-stop:
			return
		default:
		}
		if n < 4 || buf[0] != 0 || buf[1] != 0 || buf[2] != 0 {
			continue
		}
		m.udpPackets.Add(1)
		atyp := buf[3]
		off := 4
		var dstIP net.IP
		switch atyp {
		case 0x01:
			dstIP = net.IP(append([]byte(nil), buf[off:off+4]...))
			off += 4
		case 0x04:
			dstIP = net.IP(append([]byte(nil), buf[off:off+16]...))
			off += 16
		default:
			continue
		}
		dstPort := int(binary.BigEndian.Uint16(buf[off : off+2]))
		off += 2
		payload := buf[off:n]

		// For IPv6 targets in unit test, echo payload right back preserving ATYP=0x04!
		if atyp == 0x04 && dstIP.To4() == nil {
			out := make([]byte, len(buf[:off])+len(payload))
			copy(out, buf[:off])
			copy(out[off:], payload)
			_, _ = relay.WriteToUDP(out, clientAddr)
			continue
		}

		// For UDP DNS port, forward to mock DNS server and relay reply back.
		m.mu.Lock()
		dnsPort := m.udpDNSAddr.Port
		m.mu.Unlock()
		targetAddr := &net.UDPAddr{IP: dstIP, Port: dstPort}
		if dstPort == dnsPort {
			uc, err := net.DialUDP("udp4", nil, targetAddr)
			if err != nil {
				continue
			}
			_ = uc.SetDeadline(time.Now().Add(2 * time.Second))
			_, _ = uc.Write(payload)
			rbuf := make([]byte, 2048)
			rn, err := uc.Read(rbuf)
			_ = uc.Close()
			if err == nil {
				wrap := make([]byte, 0, 10+rn)
				wrap = append(wrap, 0, 0, 0, 0x01)
				wrap = append(wrap, dstIP.To4()...)
				wrap = append(wrap, byte(dstPort>>8), byte(dstPort))
				wrap = append(wrap, rbuf[:rn]...)
				_, _ = relay.WriteToUDP(wrap, clientAddr)
			}
			continue
		}

		// Generic IPv4 echo back
		out := make([]byte, 0, 10+len(payload))
		out = append(out, 0, 0, 0, 0x01)
		out = append(out, dstIP.To4()...)
		out = append(out, byte(dstPort>>8), byte(dstPort))
		out = append(out, payload...)
		_, _ = relay.WriteToUDP(out, clientAddr)
	}
}

func readSocksTarget(r io.Reader, atyp byte) (string, int, error) {
	var host string
	switch atyp {
	case 0x01:
		var b4 [4]byte
		if _, err := io.ReadFull(r, b4[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(b4[:]).String()
	case 0x04:
		var b16 [16]byte
		if _, err := io.ReadFull(r, b16[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(b16[:]).String()
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(r, l[:]); err != nil {
			return "", 0, err
		}
		db := make([]byte, int(l[0]))
		if _, err := io.ReadFull(r, db); err != nil {
			return "", 0, err
		}
		host = string(db)
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return "", 0, err
	}
	return host, int(binary.BigEndian.Uint16(pb[:])), nil
}

func strconvItoa(v int) string {
	var b [12]byte
	i := len(b)
	if v == 0 {
		return "0"
	}
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func TestSOCKS5AuthUDPAssociateAndControlDrop(t *testing.T) {
	ms := startMockSOCKS5(t, func(m *mockSOCKS5) {
		m.user = "alice"
		m.pass = "secret"
		m.returnZeroIP = true // tests wildcard 0.0.0.0 BND.ADDR substitution
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// Wrong password fails cleanly.
	_, err := socks5.DialUDPAssociate(ctx, socks5.ClientConfig{
		Address:  ms.addr,
		Username: "alice",
		Password: "wrong",
		Timeout:  2 * time.Second,
	})
	if err == nil || !strings.Contains(err.Error(), "authentication failed") {
		t.Fatalf("expected auth failure error, got %v", err)
	}

	// Valid auth succeeds and substitutes 0.0.0.0 with proxy TCP IP (127.0.0.1).
	pc, err := socks5.DialUDPAssociate(ctx, socks5.ClientConfig{
		Address:  ms.addr,
		Username: "alice",
		Password: "secret",
		Timeout:  2 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialUDPAssociate: %v", err)
	}
	defer pc.Close()
	if !pc.RelayAddr().IP.Equal(net.ParseIP("127.0.0.1")) {
		t.Fatalf("expected relay IP substituted to 127.0.0.1, got %v", pc.RelayAddr().IP)
	}

	// IPv4 target round-trip (ATYP=0x01)
	v4Target := &net.UDPAddr{IP: net.ParseIP("198.51.100.10"), Port: 4500}
	if _, err := pc.WriteTo([]byte("hello-v4"), v4Target); err != nil {
		t.Fatalf("WriteTo v4: %v", err)
	}
	buf := make([]byte, 128)
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err := pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello-v4" || from.String() != v4Target.String() {
		t.Fatalf("ReadFrom v4 got n=%d data=%q from=%v err=%v", n, string(buf[:n]), from, err)
	}

	// IPv6 target round-trip over the same IPv4 UDP relay (ATYP=0x04)
	v6Target := &net.UDPAddr{IP: net.ParseIP("2001:db8::42"), Port: 4500}
	if _, err := pc.WriteTo([]byte("hello-v6"), v6Target); err != nil {
		t.Fatalf("WriteTo v6: %v", err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, from, err = pc.ReadFrom(buf)
	if err != nil || string(buf[:n]) != "hello-v6" || from.String() != v6Target.String() {
		t.Fatalf("ReadFrom v6 got n=%d data=%q from=%v err=%v", n, string(buf[:n]), from, err)
	}

	// Dropping TCP control connection unblocks ReadFrom immediately.
	_ = pc.SetReadDeadline(time.Time{})
	readDone := make(chan error, 1)
	go func() {
		_, _, rerr := pc.ReadFrom(buf)
		readDone <- rerr
	}()
	time.Sleep(50 * time.Millisecond)
	ms.closeControlConns()
	select {
	case rerr := <-readDone:
		if rerr == nil {
			t.Fatal("expected ReadFrom error when control TCP closed")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("ReadFrom did not unblock after control TCP drop")
	}
}

func TestSOCKS5ResolveHostAndTestConnectivity(t *testing.T) {
	ms := startMockSOCKS5(t, func(m *mockSOCKS5) {
		m.dnsRecords["epdg.example.org"] = struct {
			v4 []netip.Addr
			v6 []netip.Addr
		}{
			v4: []netip.Addr{netip.MustParseAddr("198.51.100.7")},
			v6: []netip.Addr{netip.MustParseAddr("2001:db8::7")},
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	// prefer_ipv4 picks A record first
	chosen, _, err := socks5.ResolveHost(ctx, socks5.ClientConfig{
		Address:   ms.addr,
		RemoteDNS: ms.tcpDNSAddr,
		IPFamily:  "prefer_ipv4",
	}, "epdg.example.org")
	if err != nil || chosen != netip.MustParseAddr("198.51.100.7") {
		t.Fatalf("prefer_ipv4 got (%v, %v)", chosen, err)
	}

	// prefer_ipv6 picks AAAA record first
	chosen, _, err = socks5.ResolveHost(ctx, socks5.ClientConfig{
		Address:   ms.addr,
		RemoteDNS: ms.tcpDNSAddr,
		IPFamily:  "prefer_ipv6",
	}, "epdg.example.org")
	if err != nil || chosen != netip.MustParseAddr("2001:db8::7") {
		t.Fatalf("prefer_ipv6 got (%v, %v)", chosen, err)
	}

	// Full TestConnectivity green path (combined TCP+UDP DNS on same port)
	combinedRes := testConnectivityWithCombinedDNS(t, ms)
	if !combinedRes.OK || !combinedRes.TCPOK || !combinedRes.UDPAssociateOK || !combinedRes.UDPRoundtripOK {
		t.Fatalf("expected full OK TestConnectivity result, got %+v", combinedRes)
	}
	if len(combinedRes.ResolvedIPs) == 0 || combinedRes.ResolvedIPs[0] != "198.51.100.7" {
		t.Fatalf("unexpected resolved IPs: %+v", combinedRes.ResolvedIPs)
	}

	// REP=0x07 UDP disabled error reporting
	noUDP := startMockSOCKS5(t, func(m *mockSOCKS5) {
		m.rejectUDP = true
		m.dnsRecords["epdg.example.org"] = struct {
			v4 []netip.Addr
			v6 []netip.Addr
		}{
			v4: []netip.Addr{netip.MustParseAddr("198.51.100.7")},
		}
	})
	badRes := socks5.TestConnectivity(ctx, socks5.ClientConfig{
		Address:   noUDP.addr,
		RemoteDNS: noUDP.tcpDNSAddr,
		IPFamily:  "prefer_ipv4",
	}, "epdg.example.org")
	if badRes.OK || !badRes.TCPOK || badRes.UDPAssociateOK || !strings.Contains(badRes.Error, "REP=0x07") {
		t.Fatalf("expected REP=0x07 UDP disabled diagnostic, got %+v", badRes)
	}
}

func testConnectivityWithCombinedDNS(t *testing.T, ms *mockSOCKS5) socks5.DiagnosticResult {
	t.Helper()
	// Bind TCP and UDP DNS on the exact same port so a single RemoteDNS serves both steps.
	udpConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		t.Fatalf("listen combined udp dns: %v", err)
	}
	defer udpConn.Close()
	port := udpConn.LocalAddr().(*net.UDPAddr).Port
	addr := net.JoinHostPort("127.0.0.1", strconvItoa(port))

	tcpLn, err := net.Listen("tcp4", addr)
	if err != nil {
		t.Skipf("could not bind TCP on same ephemeral port %d: %v", port, err)
	}
	defer tcpLn.Close()

	ms.mu.Lock()
	prevUDP := ms.udpDNSAddr
	ms.udpDNSAddr = &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: port}
	ms.mu.Unlock()
	defer func() {
		ms.mu.Lock()
		ms.udpDNSAddr = prevUDP
		ms.mu.Unlock()
	}()

	go func() {
		buf := make([]byte, 2048)
		for {
			n, raddr, err := udpConn.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = udpConn.WriteToUDP(ms.buildDNSReply(buf[:n]), raddr)
		}
	}()
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var lb [2]byte
				for {
					if _, err := io.ReadFull(conn, lb[:]); err != nil {
						return
					}
					q := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
					if _, err := io.ReadFull(conn, q); err != nil {
						return
					}
					resp := ms.buildDNSReply(q)
					out := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
					copy(out[2:], resp)
					_, _ = conn.Write(out)
				}
			}(c)
		}
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return socks5.TestConnectivity(ctx, socks5.ClientConfig{
		Address:   ms.addr,
		RemoteDNS: addr,
		IPFamily:  "prefer_ipv4",
	}, "epdg.example.org")
}
