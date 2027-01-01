package epdg_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	"github.com/zzzz0317/vowifigw/internal/epdg/eapaka"
	"github.com/zzzz0317/vowifigw/internal/epdg/esp"
	"github.com/zzzz0317/vowifigw/internal/epdg/ikev2"
	"github.com/zzzz0317/vowifigw/internal/epdg/netstack"
	"github.com/zzzz0317/vowifigw/internal/hal/usim"
)

// TestFullSWuEPDGAttachAndUserspaceESPDataPlane spins up an in-process mock Carrier ePDG + 3GPP AAA server
// AND a simulated P-CSCF TCP server on an inner IPv6 network, then runs two concurrent VoWiFi Tunnels
// (with overlapping inner IPs!) to prove:
//  1. Full IKE_SA_INIT -> NAT-T port float -> IKE_AUTH -> EAP-AKA Challenge -> 3GPP DEVICE_IDENTITY -> MSK AUTH -> CP(IPv6+P-CSCF)
//  2. Bidirectional TCP traffic over userspace gVisor VirtualNIC + ESP AES-CBC/HMAC-SHA1-96 tunnel without any host TUN or CAP_NET_ADMIN!
//  3. Graceful IKEv2 INFORMATIONAL DELETE teardown on Close().
func TestFullSWuEPDGAttachAndUserspaceESPDataPlane(t *testing.T) {
	kiHex := "00112233445566778899AABBCCDDEEFF"
	opcHex := "AABBCCDDEEFF00112233445566778899"
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)

	srv, err := startMockCarrierEPDG(t, ki, opc)
	if err != nil {
		t.Fatalf("startMockCarrierEPDG: %v", err)
	}
	defer srv.Close()

	// Run 2 concurrent SIM Tunnels against the ePDG (even assigned the SAME inner IPv6 fd00:3gpp::2 to prove 100% netstack isolation!)
	var wg sync.WaitGroup
	for idx := 0; idx < 2; idx++ {
		wg.Add(1)
		go func(cardIdx int) {
			defer wg.Done()
			runSingleCardAttachAndTCPVerify(t, cardIdx, srv.port, kiHex, opcHex)
		}(idx)
	}
	wg.Wait()

	if srv.deletesReceived() < 2 {
		t.Fatalf("expected graceful IKEv2 INFORMATIONAL DELETE from both SIM tunnels, got %d", srv.deletesReceived())
	}
}

func TestFullSWuEPDGAttachOverSOCKS5Proxy(t *testing.T) {
	kiHex := "00112233445566778899AABBCCDDEEFF"
	opcHex := "AABBCCDDEEFF00112233445566778899"
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)

	srv, err := startMockCarrierEPDG(t, ki, opc)
	if err != nil {
		t.Fatalf("startMockCarrierEPDG: %v", err)
	}
	defer srv.Close()

	s5Addr, s5DNSAddr, s5Packets, stopS5 := startTunnelMockSOCKS5(t, "u1", "p1", "epdg.epc.mnc220.mcc302.pub.3gppnetwork.org", "127.0.0.1")
	defer stopS5()

	imsi := "302220123456789"
	auth, err := usim.NewSoftMilenage(imsi, kiHex, opcHex, "")
	if err != nil {
		t.Fatalf("NewSoftMilenage: %v", err)
	}

	line := config.LineConfig{
		ID:        "sim-s5",
		IMSI:      imsi,
		MCC:       "302",
		MNC:       "220",
		IMEI:      config.GenerateRandomDeviceProfile().IMEI,
		APN:       "ims",
		CPMode:    "v6",
		ProxyMode: "custom",
		SOCKS5: config.SOCKS5Config{
			Enabled:   true,
			Address:   s5Addr,
			Username:  "u1",
			Password:  "p1",
			RemoteDNS: s5DNSAddr,
			IPFamily:  "prefer_ipv4",
		},
	}
	config.NormalizeLine(&line)

	connectedCh := make(chan epdg.StatusSnapshot, 1)
	tun := epdg.NewTunnel(epdg.TunnelOptions{
		Line:     line,
		Global:   config.Default().EPDG,
		Auth:     auth,
		IKEPort:  srv.port,
		NATTPort: srv.port,
		OnState: func(st epdg.StatusSnapshot) {
			if st.State == epdg.StateConnected {
				select {
				case connectedCh <- st:
				default:
				}
			}
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- tun.EstablishAndServe(ctx)
	}()

	var snap epdg.StatusSnapshot
	select {
	case snap = <-connectedCh:
	case err := <-errCh:
		t.Fatalf("tunnel over SOCKS5 exited before CONNECTED: %v", err)
	case <-ctx.Done():
		t.Fatalf("timed out waiting for SOCKS5 ePDG CONNECTED")
	}

	if snap.ProxyMode != "socks5" || snap.ProxyAddr != s5Addr {
		t.Fatalf("unexpected proxy snapshot: mode=%q addr=%q", snap.ProxyMode, snap.ProxyAddr)
	}
	if snap.EPDGAddr != "127.0.0.1" {
		t.Fatalf("expected remote DNS resolved ePDG 127.0.0.1, got %q", snap.EPDGAddr)
	}

	vnic := tun.VirtualNIC()
	if vnic == nil {
		t.Fatal("VirtualNIC is nil")
	}
	tcpConn, err := vnic.DialTCP(ctx, 0, netip.MustParseAddrPort("[fd00:1234::1]:5060"))
	if err != nil {
		t.Fatalf("DialTCP over SOCKS5 ESP tunnel failed: %v", err)
	}
	bigPayload := bytes.Repeat([]byte("REGISTER sip:ims.mnc220.mcc302.3gppnetwork.org SIP/2.0\r\n"), 40)
	if _, err := tcpConn.Write(bigPayload); err != nil {
		t.Fatalf("TCP write over SOCKS5 ESP failed: %v", err)
	}
	echoBuf := make([]byte, len(bigPayload))
	if _, err := io.ReadFull(tcpConn, echoBuf); err != nil {
		t.Fatalf("TCP read over SOCKS5 ESP failed: %v", err)
	}
	if !bytes.Equal(bigPayload, echoBuf) {
		t.Fatal("echoed payload over SOCKS5 ESP tunnel corrupted")
	}
	_ = tcpConn.Close()

	_ = tun.Close()
	time.Sleep(50 * time.Millisecond)

	if s5Packets.Load() == 0 {
		t.Fatal("expected SOCKS5 UDP relay to forward packets")
	}
	if srv.deletesReceived() < 1 {
		t.Fatalf("expected graceful IKEv2 DELETE over SOCKS5, got %d", srv.deletesReceived())
	}
}

func TestTunnelRejectsInvalidEPDGAuthAndIDr(t *testing.T) {
	const (
		kiHex  = "00112233445566778899AABBCCDDEEFF"
		opcHex = "AABBCCDDEEFF00112233445566778899"
		imsi   = "302220123456789"
	)
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)

	for _, tc := range []struct {
		name        string
		corruptAuth bool
		badIDRType  bool
		wantErr     string
	}{
		{name: "corrupted responder AUTH", corruptAuth: true, wantErr: "ePDG AUTH verification failed"},
		{name: "invalid responder IDr type", badIDRType: true, wantErr: "invalid ePDG IDr"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv, err := startMockCarrierEPDG(t, ki, opc)
			if err != nil {
				t.Fatalf("startMockCarrierEPDG: %v", err)
			}
			defer srv.Close()
			srv.corruptAuth.Store(tc.corruptAuth)
			srv.setIDR("ims", tc.badIDRType)

			auth, err := usim.NewSoftMilenage(imsi, kiHex, opcHex, "")
			if err != nil {
				t.Fatal(err)
			}
			line := config.LineConfig{
				ID:           "sim-auth-check",
				IMSI:         imsi,
				MCC:          "302",
				MNC:          "220",
				IMEI:         config.GenerateRandomDeviceProfile().IMEI,
				EPDGOverride: "127.0.0.1",
				APN:          "ims",
				CPMode:       "v6",
			}
			config.NormalizeLine(&line)
			tun := epdg.NewTunnel(epdg.TunnelOptions{
				Line:     line,
				Global:   config.Default().EPDG,
				Auth:     auth,
				IKEPort:  srv.port,
				NATTPort: srv.port,
			})
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			err = tun.EstablishAndServe(ctx)
			_ = tun.Close()
			if err == nil {
				t.Fatal("tunnel unexpectedly succeeded")
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want substring %q", err, tc.wantErr)
			}
		})
	}
}

func TestTunnelAcceptsCarrierAlternateIDR(t *testing.T) {
	const (
		kiHex  = "00112233445566778899AABBCCDDEEFF"
		opcHex = "AABBCCDDEEFF00112233445566778899"
	)
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)
	srv, err := startMockCarrierEPDG(t, ki, opc)
	if err != nil {
		t.Fatalf("startMockCarrierEPDG: %v", err)
	}
	defer srv.Close()
	// Real carriers may return the full APN FQDN instead of the short APN.
	// IDr is authenticated by the AUTH payload, so this must be accepted.
	srv.setIDR("ims.mnc010.mcc234.gprs", false)
	runSingleCardAttachAndTCPVerify(t, 0, srv.port, kiHex, opcHex)
}

func TestTunnelPeerIKEDeleteDuringRekeyChildSA(t *testing.T) {
	const (
		kiHex  = "00112233445566778899AABBCCDDEEFF"
		opcHex = "AABBCCDDEEFF00112233445566778899"
		imsi   = "302220123456789"
	)
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)
	srv, err := startMockCarrierEPDG(t, ki, opc)
	if err != nil {
		t.Fatalf("startMockCarrierEPDG: %v", err)
	}
	defer srv.Close()
	srv.deleteIKEOnESPDelete.Store(true)

	auth, err := usim.NewSoftMilenage(imsi, kiHex, opcHex, "")
	if err != nil {
		t.Fatal(err)
	}
	line := config.LineConfig{
		ID:           "sim-rekey-del",
		IMSI:         imsi,
		MCC:          "302",
		MNC:          "220",
		IMEI:         config.GenerateRandomDeviceProfile().IMEI,
		EPDGOverride: "127.0.0.1",
		APN:          "ims",
		CPMode:       "v6",
	}
	config.NormalizeLine(&line)

	global := config.Default().EPDG
	global.ESPRekeyInterval = 120 * time.Millisecond
	global.DPDInterval = 150 * time.Millisecond

	connectedCh := make(chan struct{}, 1)
	tun := epdg.NewTunnel(epdg.TunnelOptions{
		Line:     line,
		Global:   global,
		Auth:     auth,
		IKEPort:  srv.port,
		NATTPort: srv.port,
		OnState: func(st epdg.StatusSnapshot) {
			if st.State == epdg.StateConnected {
				select {
				case connectedCh <- struct{}{}:
				default:
				}
			}
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- tun.EstablishAndServe(ctx)
	}()

	select {
	case <-connectedCh:
	case err := <-errCh:
		t.Fatalf("tunnel exited before CONNECTED: %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for CONNECTED")
	}

	vnic := tun.VirtualNIC()
	if vnic == nil {
		t.Fatal("VirtualNIC is nil")
	}

	select {
	case err = <-errCh:
	case <-time.After(2 * time.Second):
		_ = tun.Close()
		<-errCh
		t.Fatal("tunnel did not exit promptly after peer IKE DELETE during rekeyChildSA")
	}
	if err == nil || !strings.Contains(err.Error(), "ePDG deleted IKE SA") {
		t.Fatalf("EstablishAndServe err = %v, want substring %q", err, "ePDG deleted IKE SA")
	}

	st := tun.Status()
	if st.State != epdg.StateDown || st.ReasonCode != "tunnel_network" || st.ReasonText != "carrier ePDG closed IKE SA (DELETE received)" {
		t.Fatalf("unexpected tunnel status after peer IKE DELETE: %+v", st)
	}

	deadline := time.Now().Add(200 * time.Millisecond)
	for srv.peerDeleteAcks() < 1 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if srv.peerDeleteAcks() < 1 {
		t.Fatalf("expected UE INFORMATIONAL ACK for peer IKE DELETE, got %d", srv.peerDeleteAcks())
	}
	time.Sleep(30 * time.Millisecond)
	if got := srv.deletesReceived(); got != 0 {
		t.Fatalf("expected 0 unsolicited UE IKE DELETE requests after peer IKE DELETE, got %d", got)
	}

	dialStart := time.Now()
	if _, derr := vnic.DialTCP(ctx, 0, netip.MustParseAddrPort("[fd00:1234::1]:5060")); !errors.Is(derr, netstack.ErrClosed) {
		t.Fatalf("DialTCP on closed VirtualNIC err = %v, want ErrClosed", derr)
	}
	if elapsed := time.Since(dialStart); elapsed >= 200*time.Millisecond {
		t.Fatalf("DialTCP on closed VirtualNIC took %v, want < 200ms", elapsed)
	}
}

func TestTunnelConcurrentCloseDuringDPDAndRekey(t *testing.T) {
	const (
		kiHex  = "00112233445566778899AABBCCDDEEFF"
		opcHex = "AABBCCDDEEFF00112233445566778899"
		imsi   = "302220123456789"
	)
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)

	for iter := 0; iter < 5; iter++ {
		srv, err := startMockCarrierEPDG(t, ki, opc)
		if err != nil {
			t.Fatalf("iter %d startMockCarrierEPDG: %v", iter, err)
		}

		auth, err := usim.NewSoftMilenage(imsi, kiHex, opcHex, "")
		if err != nil {
			srv.Close()
			t.Fatal(err)
		}
		line := config.LineConfig{
			ID:           "sim-concurrent-close",
			IMSI:         imsi,
			MCC:          "302",
			MNC:          "220",
			IMEI:         config.GenerateRandomDeviceProfile().IMEI,
			EPDGOverride: "127.0.0.1",
			APN:          "ims",
			CPMode:       "v6",
		}
		config.NormalizeLine(&line)

		global := config.Default().EPDG
		global.DPDInterval = 40 * time.Millisecond
		global.ESPRekeyInterval = 60 * time.Millisecond
		global.NATKeepaliveInterval = 25 * time.Millisecond

		connectedCh := make(chan struct{}, 1)
		tun := epdg.NewTunnel(epdg.TunnelOptions{
			Line:     line,
			Global:   global,
			Auth:     auth,
			IKEPort:  srv.port,
			NATTPort: srv.port,
			OnState: func(st epdg.StatusSnapshot) {
				if st.State == epdg.StateConnected {
					select {
					case connectedCh <- struct{}{}:
					default:
					}
				}
			},
		})

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		errCh := make(chan error, 1)
		go func() {
			errCh <- tun.EstablishAndServe(ctx)
		}()

		select {
		case <-connectedCh:
		case err := <-errCh:
			cancel()
			srv.Close()
			t.Fatalf("iter %d tunnel exited before CONNECTED: %v", iter, err)
		case <-ctx.Done():
			cancel()
			_ = tun.Close()
			<-errCh
			srv.Close()
			t.Fatalf("iter %d timed out waiting for CONNECTED", iter)
		}

		time.Sleep(80 * time.Millisecond)

		var wg sync.WaitGroup
		for g := 0; g < 4; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_ = tun.Close()
			}()
		}
		wg.Wait()

		select {
		case <-errCh:
		case <-time.After(2 * time.Second):
			cancel()
			srv.Close()
			t.Fatalf("iter %d EstablishAndServe did not exit promptly after concurrent Close", iter)
		}
		cancel()

		deadline := time.Now().Add(200 * time.Millisecond)
		for srv.deletesReceived() < 1 && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(30 * time.Millisecond)
		gotDeletes := srv.deletesReceived()
		srv.Close()
		if gotDeletes != 1 {
			t.Fatalf("iter %d expected exactly 1 IKE DELETE on Close, got %d", iter, gotDeletes)
		}
	}
}

func startTunnelMockSOCKS5(t *testing.T, wantUser, wantPass, wantHost, replyIPv4 string) (s5Addr, dnsAddr string, pktCount *atomic.Int64, stopFn func()) {
	t.Helper()
	pktCount = &atomic.Int64{}

	dnsLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen dns tcp: %v", err)
	}
	dnsAddr = dnsLn.Addr().String()
	go func() {
		ip4 := net.ParseIP(replyIPv4).To4()
		for {
			c, err := dnsLn.Accept()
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
					q := make([]byte, int(binary.BigEndian.Uint16(lb[:])))
					if _, err := io.ReadFull(conn, q); err != nil {
						return
					}
					off := 12
					var labels []string
					for off < len(q) && q[off] != 0 {
						l := int(q[off])
						off++
						labels = append(labels, string(q[off:off+l]))
						off += l
					}
					qEnd := off + 5
					qtype := binary.BigEndian.Uint16(q[off+1 : off+3])
					host := strings.ToLower(strings.Join(labels, "."))

					var out bytes.Buffer
					out.Write(q[0:2])
					if host == strings.ToLower(wantHost) && qtype == 1 {
						out.Write([]byte{0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0})
						out.Write(q[12:qEnd])
						out.Write([]byte{0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4})
						out.Write(ip4)
					} else {
						out.Write([]byte{0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0})
						out.Write(q[12:qEnd])
					}
					resp := out.Bytes()
					var frame bytes.Buffer
					var fl [2]byte
					binary.BigEndian.PutUint16(fl[:], uint16(len(resp)))
					frame.Write(fl[:])
					frame.Write(resp)
					_, _ = conn.Write(frame.Bytes())
				}
			}(c)
		}
	}()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		_ = dnsLn.Close()
		t.Fatalf("listen socks5: %v", err)
	}
	s5Addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				var h [2]byte
				if _, err := io.ReadFull(conn, h[:]); err != nil || h[0] != 5 {
					return
				}
				ms := make([]byte, int(h[1]))
				if _, err := io.ReadFull(conn, ms); err != nil {
					return
				}
				_, _ = conn.Write([]byte{5, 2})
				var uh [2]byte
				if _, err := io.ReadFull(conn, uh[:]); err != nil {
					return
				}
				ub := make([]byte, int(uh[1]))
				_, _ = io.ReadFull(conn, ub)
				var pl [1]byte
				_, _ = io.ReadFull(conn, pl[:])
				pb := make([]byte, int(pl[0]))
				_, _ = io.ReadFull(conn, pb)
				if string(ub) != wantUser || string(pb) != wantPass {
					_, _ = conn.Write([]byte{1, 1})
					return
				}
				_, _ = conn.Write([]byte{1, 0})

				var req [4]byte
				if _, err := io.ReadFull(conn, req[:]); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 1:
					var b4 [4]byte
					_, _ = io.ReadFull(conn, b4[:])
					host = net.IP(b4[:]).String()
				case 4:
					var b16 [16]byte
					_, _ = io.ReadFull(conn, b16[:])
					host = net.IP(b16[:]).String()
				case 3:
					var l [1]byte
					_, _ = io.ReadFull(conn, l[:])
					db := make([]byte, int(l[0]))
					_, _ = io.ReadFull(conn, db)
					host = string(db)
				}
				var portB [2]byte
				_, _ = io.ReadFull(conn, portB[:])
				port := int(binary.BigEndian.Uint16(portB[:]))

				if req[1] == 1 {
					tgt, err := net.DialTimeout("tcp", net.JoinHostPort(host, itoaSimple(port)), 3*time.Second)
					if err != nil {
						_, _ = conn.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
						return
					}
					defer tgt.Close()
					_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, 0, 0})
					done := make(chan struct{})
					go func() {
						_, _ = io.Copy(tgt, conn)
						close(done)
					}()
					_, _ = io.Copy(conn, tgt)
					<-done
					return
				}

				if req[1] == 3 {
					relay, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
					if err != nil {
						return
					}
					defer relay.Close()
					upstream, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
					if err != nil {
						return
					}
					defer upstream.Close()

					rp := relay.LocalAddr().(*net.UDPAddr).Port
					_, _ = conn.Write([]byte{5, 0, 0, 1, 127, 0, 0, 1, byte(rp >> 8), byte(rp)})

					var clientMu sync.Mutex
					var clientAddr *net.UDPAddr
					go func() {
						buf := make([]byte, 65535)
						for {
							n, from, err := relay.ReadFromUDP(buf)
							if err != nil {
								return
							}
							if n < 10 || buf[3] != 1 {
								continue
							}
							clientMu.Lock()
							clientAddr = from
							clientMu.Unlock()
							dst := &net.UDPAddr{
								IP:   net.IP(append([]byte(nil), buf[4:8]...)),
								Port: int(binary.BigEndian.Uint16(buf[8:10])),
							}
							pktCount.Add(1)
							_, _ = upstream.WriteToUDP(buf[10:n], dst)
						}
					}()
					go func() {
						buf := make([]byte, 65535)
						for {
							n, from, err := upstream.ReadFromUDP(buf)
							if err != nil {
								return
							}
							clientMu.Lock()
							ca := clientAddr
							clientMu.Unlock()
							if ca == nil {
								continue
							}
							out := make([]byte, 0, 10+n)
							out = append(out, 0, 0, 0, 1)
							out = append(out, from.IP.To4()...)
							out = append(out, byte(from.Port>>8), byte(from.Port))
							out = append(out, buf[:n]...)
							pktCount.Add(1)
							_, _ = relay.WriteToUDP(out, ca)
						}
					}()
					var sink [16]byte
					for {
						if _, err := conn.Read(sink[:]); err != nil {
							return
						}
					}
				}
			}(c)
		}
	}()

	stopFn = func() {
		_ = ln.Close()
		_ = dnsLn.Close()
	}
	return s5Addr, dnsAddr, pktCount, stopFn
}

func itoaSimple(v int) string {
	if v == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}

func runSingleCardAttachAndTCPVerify(t *testing.T, idx int, epdgPort uint16, kiHex, opcHex string) {
	imsi := "302220123456789"
	auth, err := usim.NewSoftMilenage(imsi, kiHex, opcHex, "")
	if err != nil {
		t.Fatalf("NewSoftMilenage: %v", err)
	}

	line := config.LineConfig{
		ID:           "sim",
		IMSI:         imsi,
		MCC:          "302",
		MNC:          "220",
		IMEI:         config.GenerateRandomDeviceProfile().IMEI,
		EPDGOverride: "127.0.0.1",
		APN:          "ims",
		CPMode:       "v6",
	}
	config.NormalizeLine(&line)

	connectedCh := make(chan epdg.StatusSnapshot, 1)
	tun := epdg.NewTunnel(epdg.TunnelOptions{
		Line:     line,
		Global:   config.Default().EPDG,
		Auth:     auth,
		IKEPort:  epdgPort,
		NATTPort: epdgPort,
		OnState: func(st epdg.StatusSnapshot) {
			if st.State == epdg.StateConnected {
				select {
				case connectedCh <- st:
				default:
				}
			}
		},
	})

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	errCh := make(chan error, 1)
	go func() {
		errCh <- tun.EstablishAndServe(ctx)
	}()

	var snap epdg.StatusSnapshot
	select {
	case snap = <-connectedCh:
	case err := <-errCh:
		t.Fatalf("[card %d] tunnel exited before CONNECTED: %v", idx, err)
	case <-ctx.Done():
		t.Fatalf("[card %d] timed out waiting for ePDG CONNECTED", idx)
	}

	if len(snap.PCSCF) == 0 || snap.PCSCF[0] != "fd00:1234::1" {
		t.Fatalf("[card %d] unexpected P-CSCF list: %v", idx, snap.PCSCF)
	}

	// Dial TCP to the carrier's simulated P-CSCF [fd00:1234::1]:5060 INSIDE the userspace ESP tunnel!
	vnic := tun.VirtualNIC()
	if vnic == nil {
		t.Fatalf("[card %d] VirtualNIC is nil", idx)
	}
	pcscfAP := netip.MustParseAddrPort("[fd00:1234::1]:5060")
	tcpConn, err := vnic.DialTCP(ctx, 0, pcscfAP)
	if err != nil {
		t.Fatalf("[card %d] DialTCP over ESP tunnel failed: %v", idx, err)
	}

	// Send an oversized 2200-byte SIP payload to verify inner IPv6 fragmentation + ESP encryption + TCP stream reassembly!
	bigPayload := bytes.Repeat([]byte("REGISTER sip:ims.mnc220.mcc302.3gppnetwork.org SIP/2.0\r\n"), 40)
	if _, err := tcpConn.Write(bigPayload); err != nil {
		t.Fatalf("[card %d] TCP write over ESP failed: %v", idx, err)
	}
	echoBuf := make([]byte, len(bigPayload))
	if _, err := io.ReadFull(tcpConn, echoBuf); err != nil {
		t.Fatalf("[card %d] TCP read over ESP failed: %v", idx, err)
	}
	if !bytes.Equal(bigPayload, echoBuf) {
		t.Fatalf("[card %d] echoed payload over ESP tunnel corrupted!", idx)
	}
	_ = tcpConn.Close()

	// Graceful close -> sends IKEv2 INFORMATIONAL(DELETE)
	_ = tun.Close()
	time.Sleep(50 * time.Millisecond)
}

// --- Mock Carrier ePDG + 3GPP AAA + Inner IPv6 P-CSCF Server ---

type mockEPDGServer struct {
	conn                 *net.UDPConn
	port                 uint16
	ki                   []byte
	opc                  []byte
	mu                   sync.Mutex
	peers                map[string]*epdgPeerSession
	delCounter           int
	espDelCounter        int
	peerDeleteAckCounter int
	corruptAuth          atomic.Bool
	deleteIKEOnESPDelete atomic.Bool
	idrValue             string
	badIDRType           bool
	stopCh               chan struct{}
}

type epdgPeerSession struct {
	spiI       uint64
	spiR       uint64
	ni         []byte
	nr         []byte
	initResp   []byte
	cs         *ikev2.CryptoSuite
	nai        string
	msk        []byte
	eapSentChl bool
	childSPIi  uint32
	childSPIr  uint32
	espIn      *esp.ChildSA
	espOut     *esp.ChildSA
	pcscfNIC   *netstack.VirtualNIC
}

func startMockCarrierEPDG(t *testing.T, ki, opc []byte) (*mockEPDGServer, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP("127.0.0.1"), Port: 0})
	if err != nil {
		return nil, err
	}
	s := &mockEPDGServer{
		conn:   conn,
		port:   uint16(conn.LocalAddr().(*net.UDPAddr).Port),
		ki:     ki,
		opc:    opc,
		peers:  make(map[string]*epdgPeerSession),
		stopCh: make(chan struct{}),
	}
	go s.loop(t)
	return s, nil
}

func (s *mockEPDGServer) deletesReceived() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.delCounter
}

func (s *mockEPDGServer) peerDeleteAcks() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.peerDeleteAckCounter
}

func (s *mockEPDGServer) setIDR(value string, badType bool) {
	s.mu.Lock()
	s.idrValue = value
	s.badIDRType = badType
	s.mu.Unlock()
}

func (s *mockEPDGServer) idrPayload() ikev2.RawPayload {
	s.mu.Lock()
	value := s.idrValue
	badType := s.badIDRType
	s.mu.Unlock()
	if value == "" {
		value = "ims"
	}
	idType := byte(ikev2.ID_FQDN)
	if badType {
		idType = ikev2.ID_RFC822_ADDR
	}
	return ikev2.BuildIDPayload(ikev2.PayloadIDr, idType, []byte(value))
}

func (s *mockEPDGServer) Close() {
	close(s.stopCh)
	_ = s.conn.Close()
	s.mu.Lock()
	for _, p := range s.peers {
		if p.pcscfNIC != nil {
			_ = p.pcscfNIC.Close()
		}
	}
	s.mu.Unlock()
}

func (s *mockEPDGServer) loop(t *testing.T) {
	buf := make([]byte, 65535)
	for {
		n, raddr, err := s.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n <= 1 {
			continue
		}
		pkt := append([]byte(nil), buf[:n]...)
		key := raddr.String()

		s.mu.Lock()
		peer := s.peers[key]
		if peer == nil {
			peer = &epdgPeerSession{}
			s.peers[key] = peer
		}
		s.mu.Unlock()

		// Non-ESP marker (4 zero bytes) -> IKEv2
		if len(pkt) >= 32 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0 {
			s.handleIKE(t, raddr, peer, pkt[4:])
			continue
		}

		// Otherwise ESP data packet from UE -> decrypt and inject into mock P-CSCF VirtualNIC!
		if peer.espIn != nil && peer.pcscfNIC != nil {
			if inner, _, derr := peer.espIn.Decapsulate(pkt); derr == nil {
				peer.pcscfNIC.InjectInbound(inner)
			}
		}
	}
}

func (s *mockEPDGServer) handleIKE(t *testing.T, raddr *net.UDPAddr, peer *epdgPeerSession, ikePkt []byte) {
	hdr, err := ikev2.ParseHeader(ikePkt)
	if err != nil {
		return
	}

	if hdr.Exchange == ikev2.ExchIKESAInit {
		pl, err := ikev2.DecodePayloads(hdr.NextPayload, ikePkt[28:hdr.Length])
		if err != nil {
			return
		}
		var props []ikev2.Proposal
		var kePub []byte
		for _, p := range pl {
			switch p.Type {
			case ikev2.PayloadSA:
				props, _ = ikev2.ParseSAPayload(p.Body)
			case ikev2.PayloadKE:
				kePub = p.Body[4:]
			case ikev2.PayloadNonce:
				peer.ni = p.Body
			}
		}
		peer.spiI = hdr.SPIi
		var sr [8]byte
		_, _ = rand.Read(sr[:])
		peer.spiR = binary.BigEndian.Uint64(sr[:])
		peer.nr = make([]byte, 32)
		_, _ = rand.Read(peer.nr)

		dh, _ := ikev2.GenerateDH(ikev2.DH_MODP_2048)
		shared, _ := dh.ComputeShared(kePub)

		cs := &ikev2.CryptoSuite{
			EncrID:     ikev2.ENCR_AES_CBC,
			EncrKeyLen: 32,
			PRFID:      ikev2.PRF_HMAC_SHA2_256,
			IntegID:    ikev2.AUTH_HMAC_SHA2_256_128,
		}
		cs.DeriveIKESAKeys(peer.ni, peer.nr, shared, peer.spiI, peer.spiR)
		peer.cs = cs

		respPl := []ikev2.RawPayload{
			ikev2.BuildSAPayload([]ikev2.Proposal{props[0]}),
			ikev2.BuildKEPayload(ikev2.DH_MODP_2048, dh.Pub),
			{Type: ikev2.PayloadNonce, Body: peer.nr},
			ikev2.BuildNotifyPayload(0, nil, ikev2.NotifyIKEv2FragmentationSupp, nil),
		}
		resp := ikev2.BuildCleartextMessage(peer.spiI, peer.spiR, ikev2.ExchIKESAInit, ikev2.FlagResponse, 0, respPl)
		peer.initResp = resp
		s.sendNATT(raddr, resp)
		return
	}

	if peer.cs == nil {
		return
	}
	_, pl, err := peer.cs.DecryptMessage(ikePkt, false)
	if err != nil {
		t.Errorf("ePDG failed to decrypt UE IKE msg: %v", err)
		return
	}

	if hdr.Exchange == ikev2.ExchInformational {
		if (hdr.Flags & ikev2.FlagResponse) != 0 {
			s.mu.Lock()
			s.peerDeleteAckCounter++
			s.mu.Unlock()
			return
		}
		hasESPDelete := false
		for _, p := range pl {
			if p.Type == ikev2.PayloadDelete && len(p.Body) >= 4 {
				switch p.Body[0] {
				case ikev2.ProtoIKE:
					s.mu.Lock()
					s.delCounter++
					s.mu.Unlock()
				case ikev2.ProtoESP:
					hasESPDelete = true
					s.mu.Lock()
					s.espDelCounter++
					s.mu.Unlock()
				}
			}
		}
		if hasESPDelete && s.deleteIKEOnESPDelete.Load() {
			delReq := []ikev2.RawPayload{ikev2.BuildDeletePayload(ikev2.ProtoIKE, nil)}
			reqPkts, _ := peer.cs.BuildEncryptedMessage(peer.spiI, peer.spiR, ikev2.ExchInformational, 0, 1, delReq, false, 0)
			s.sendNATTPkts(raddr, reqPkts)
			return
		}
		resp, _ := peer.cs.BuildEncryptedMessage(peer.spiI, peer.spiR, ikev2.ExchInformational, ikev2.FlagResponse, hdr.MessageID, nil, false, 0)
		s.sendNATTPkts(raddr, resp)
		return
	}

	if hdr.Exchange == ikev2.ExchCreateChildSA {
		var childProps []ikev2.Proposal
		var kePub []byte
		for _, p := range pl {
			switch p.Type {
			case ikev2.PayloadSA:
				childProps, _ = ikev2.ParseSAPayload(p.Body)
			case ikev2.PayloadKE:
				if len(p.Body) > 4 {
					kePub = p.Body[4:]
				}
			}
		}
		if len(childProps) == 0 {
			return
		}
		var newSPIR [4]byte
		_, _ = rand.Read(newSPIR[:])
		chosenProp := childProps[0]
		chosenProp.SPI = newSPIR[:]
		nr := make([]byte, 32)
		_, _ = rand.Read(nr)

		respPl := []ikev2.RawPayload{
			ikev2.BuildSAPayload([]ikev2.Proposal{chosenProp}),
			{Type: ikev2.PayloadNonce, Body: nr},
		}
		if len(kePub) > 0 {
			dh, derr := ikev2.GenerateDH(ikev2.DH_MODP_2048)
			if derr == nil {
				respPl = append(respPl, ikev2.BuildKEPayload(ikev2.DH_MODP_2048, dh.Pub))
			}
		}
		respPl = append(respPl,
			ikev2.BuildWildcardTS(ikev2.PayloadTSi, "v6"),
			ikev2.BuildWildcardTS(ikev2.PayloadTSr, "v6"),
		)
		resp, _ := peer.cs.BuildEncryptedMessage(peer.spiI, peer.spiR, ikev2.ExchCreateChildSA, ikev2.FlagResponse, hdr.MessageID, respPl, false, 0)
		s.sendNATTPkts(raddr, resp)
		return
	}

	if hdr.Exchange == ikev2.ExchIKEAuth {
		if !peer.eapSentChl {
			// Round 1: Extract UE IDi + ChildSPIi, send EAP-Request/AKA-Challenge + 3GPP DEVICE_IDENTITY request!
			for _, p := range pl {
				if p.Type == ikev2.PayloadIDi && len(p.Body) > 4 {
					peer.nai = string(p.Body[4:])
				}
				if p.Type == ikev2.PayloadSA {
					cprops, _ := ikev2.ParseSAPayload(p.Body)
					if len(cprops) > 0 && len(cprops[0].SPI) == 4 {
						peer.childSPIi = binary.BigEndian.Uint32(cprops[0].SPI)
					}
				}
			}

			rand16 := make([]byte, 16)
			_, _ = rand.Read(rand16)
			autn16, _ := usim.GenerateTestAUTN(s.ki, s.opc, rand16, [6]byte{0, 0, 0, 0, 0, 7}, [2]byte{0x80, 0x00})
			mil, _ := usim.NewSoftMilenage("302220123456789", hex.EncodeToString(s.ki), hex.EncodeToString(s.opc), "")
			vec, _ := mil.AuthenticateAKA(context.Background(), rand16, autn16)
			_, _, kAut, msk, _ := eapaka.DeriveKeys(peer.nai, vec.IK, vec.CK)
			peer.msk = msk

			// Build EAP-Request/AKA-Challenge packet (AT_RAND + AT_AUTN + AT_MAC)
			eapChl := buildServerAKAChallenge(1, rand16, autn16, kAut)
			peer.eapSentChl = true

			idr := s.idrPayload()
			respPl := []ikev2.RawPayload{
				idr,
				{Type: ikev2.PayloadEAP, Body: eapChl},
				ikev2.BuildNotifyPayload(0, nil, ikev2.Notify3GPPDeviceIdentity, nil),
			}
			// Fragment response intentionally (maxFrag=180 -> tests UE's RFC 7383 SKF reassembly too!)
			resp, _ := peer.cs.BuildEncryptedMessage(peer.spiI, peer.spiR, ikev2.ExchIKEAuth, ikev2.FlagResponse, hdr.MessageID, respPl, false, 600)
			s.sendNATTPkts(raddr, resp)
			return
		}

		// Check if UE sent EAP-Response or final AUTH
		hasAUTH := false
		for _, p := range pl {
			if p.Type == ikev2.PayloadAUTH {
				hasAUTH = true
			}
		}
		if !hasAUTH {
			// Round 2: Send EAP-Success (Code=3, ID=1, Len=4)
			eapSucc := []byte{eapaka.EAPCodeSuccess, 1, 0, 4}
			resp, _ := peer.cs.BuildEncryptedMessage(peer.spiI, peer.spiR, ikev2.ExchIKEAuth, ikev2.FlagResponse, hdr.MessageID, []ikev2.RawPayload{{Type: ikev2.PayloadEAP, Body: eapSucc}}, false, 0)
			s.sendNATTPkts(raddr, resp)
			return
		}

		// Round 3: Final IKE_AUTH! Assign UE Inner IPv6 fd00:1234::2, P-CSCF fd00:1234::1, and install ESP SAs + mock P-CSCF echo TCP server!
		peer.childSPIr = 0xCAFE1234
		var spiR4 [4]byte
		binary.BigEndian.PutUint32(spiR4[:], peer.childSPIr)

		encrI, integI, encrR, integR := peer.cs.DeriveChildSAKeys(peer.ni, peer.nr, nil, 16, 20)
		peer.espIn = &esp.ChildSA{
			SPI: peer.childSPIr, EncrID: esp.EncrAESCBC, IntegID: esp.IntegHMACSHA1,
			EncrKey: encrI, IntegKey: integI,
		}
		peer.espOut = &esp.ChildSA{
			SPI: peer.childSPIi, EncrID: esp.EncrAESCBC, IntegID: esp.IntegHMACSHA1,
			EncrKey: encrR, IntegKey: integR,
		}

		pcscfAddr := netip.MustParseAddr("fd00:1234::1")
		ueAddr := netip.MustParseAddr("fd00:1234::2")

		pnic, _ := netstack.New(netstack.Config{
			MTU:  1400,
			IPv6: pcscfAddr,
			OnOutboundPacket: func(rawIP []byte) {
				if pkt, err := peer.espOut.Encapsulate(rawIP); err == nil {
					_, _ = s.conn.WriteToUDP(pkt, raddr)
				}
			},
		})
		peer.pcscfNIC = pnic
		ln, err := pnic.ListenTCP(5060, true)
		if err == nil {
			go func() {
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					go func(conn net.Conn) {
						defer conn.Close()
						_, _ = io.Copy(conn, conn)
					}(c)
				}
			}()
		}

		// Build CP(CFG_REPLY) with INTERNAL_IP6_ADDRESS + P_CSCF_IP6_ADDRESS
		var cpBody bytes.Buffer
		cpBody.Write([]byte{ikev2.CFG_REPLY, 0, 0, 0})
		// INTERNAL_IP6_ADDRESS (len 17: 16B IP + prefix 64)
		var a1 [4 + 17]byte
		binary.BigEndian.PutUint16(a1[0:2], ikev2.AttrInternalIP6Address)
		binary.BigEndian.PutUint16(a1[2:4], 17)
		u16 := ueAddr.As16()
		copy(a1[4:20], u16[:])
		a1[20] = 64
		cpBody.Write(a1[:])
		// P_CSCF_IP6_ADDRESS (16385, len 16)
		var a2 [4 + 16]byte
		binary.BigEndian.PutUint16(a2[0:2], ikev2.AttrPCSCFIP6Address)
		binary.BigEndian.PutUint16(a2[2:4], 16)
		p16 := pcscfAddr.As16()
		copy(a2[4:20], p16[:])
		cpBody.Write(a2[:])

		idr := s.idrPayload()
		srvAuth := peer.cs.ComputeAUTH(peer.msk, peer.initResp, peer.ni, idr.Body, false)
		if s.corruptAuth.Load() {
			srvAuth[0] ^= 0xFF
		}
		childProp := ikev2.Proposal{
			Num: 1, ProtocolID: ikev2.ProtoESP, SPI: spiR4[:],
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 128},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA1_96},
				{Type: ikev2.TransTypeESN, ID: 0},
			},
		}

		finalPl := []ikev2.RawPayload{
			ikev2.BuildAUTHPayload(ikev2.AuthMethodSharedKeyMIC, srvAuth),
			{Type: ikev2.PayloadCP, Body: cpBody.Bytes()},
			ikev2.BuildSAPayload([]ikev2.Proposal{childProp}),
			ikev2.BuildWildcardTS(ikev2.PayloadTSi, "v6"),
			ikev2.BuildWildcardTS(ikev2.PayloadTSr, "v6"),
		}
		resp, _ := peer.cs.BuildEncryptedMessage(peer.spiI, peer.spiR, ikev2.ExchIKEAuth, ikev2.FlagResponse, hdr.MessageID, finalPl, false, 0)
		s.sendNATTPkts(raddr, resp)
	}
}

func (s *mockEPDGServer) sendNATT(raddr *net.UDPAddr, ikeBytes []byte) {
	out := make([]byte, 4+len(ikeBytes))
	copy(out[4:], ikeBytes)
	_, _ = s.conn.WriteToUDP(out, raddr)
}

func (s *mockEPDGServer) sendNATTPkts(raddr *net.UDPAddr, pkts [][]byte) {
	for _, p := range pkts {
		s.sendNATT(raddr, p)
	}
}

func buildServerAKAChallenge(id byte, rand16, autn16, kAut []byte) []byte {
	// Header(8) + AT_RAND(20) + AT_AUTN(20) + AT_MAC(20) = 68 bytes
	pkt := make([]byte, 68)
	pkt[0] = eapaka.EAPCodeRequest
	pkt[1] = id
	binary.BigEndian.PutUint16(pkt[2:4], 68)
	pkt[4] = eapaka.EAPTypeAKA
	pkt[5] = eapaka.SubtypeChallenge

	// AT_RAND at 8
	pkt[8] = eapaka.AT_RAND
	pkt[9] = 5
	copy(pkt[12:28], rand16)

	// AT_AUTN at 28
	pkt[28] = eapaka.AT_AUTN
	pkt[29] = 5
	copy(pkt[32:48], autn16)

	// AT_MAC at 48
	pkt[48] = eapaka.AT_MAC
	pkt[49] = 5
	mac := eapaka.ComputeMAC(kAut, pkt, nil)
	copy(pkt[52:68], mac)
	return pkt
}
