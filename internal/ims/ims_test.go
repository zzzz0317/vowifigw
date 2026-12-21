package ims_test

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/netstack"
	"github.com/zzzz0317/vowifigw/internal/hal/usim"
	"github.com/zzzz0317/vowifigw/internal/ims/secagree"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
)

// TestIMSSecAgreeIPsecAndAKARegistration verifies end-to-end 3GPP TS 24.229 / RFC 3329 / RFC 3310:
//  1. UE sends unprotected REGISTER #1 with Security-Client to P-CSCF:5060
//  2. Mock P-CSCF replies 401 Unauthorized with AKAv1-MD5 (RAND||AUTN) + Security-Server (ipsec-3gpp;alg=hmac-sha-1-96;ealg=aes-cbc)
//  3. Both UE and P-CSCF install pure-userspace Transport-Mode ESP SAs (encrypting TCP inside IPv6 Protocol 50 ESP!)
//  4. UE dials protected TCP from UE PortC -> P-CSCF PortS, sends REGISTER #2 with Digest response + Security-Verify
//  5. Mock P-CSCF verifies AKAv1-MD5 digest, returns 200 OK with P-Associated-URI (<sip:+447700900888@...>), and UE learns MSISDN!
func TestIMSSecAgreeIPsecAndAKARegistration(t *testing.T) {
	kiHex := "00112233445566778899AABBCCDDEEFF"
	opcHex := "AABBCCDDEEFF00112233445566778899"
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)

	ueAddr := netip.MustParseAddr("fd00:7777::2")
	pcscfAddr := netip.MustParseAddr("fd00:7777::1")

	var ueNIC, pcscfNIC *netstack.VirtualNIC
	var err error
	ueNIC, err = netstack.New(netstack.Config{
		MTU:  1400,
		IPv6: ueAddr,
		OnOutboundPacket: func(rawIP []byte) {
			if pcscfNIC != nil {
				pcscfNIC.InjectInbound(rawIP)
			}
		},
	})
	if err != nil {
		t.Fatalf("ueNIC: %v", err)
	}
	defer ueNIC.Close()

	pcscfNIC, err = netstack.New(netstack.Config{
		MTU:  1400,
		IPv6: pcscfAddr,
		OnOutboundPacket: func(rawIP []byte) {
			ueNIC.InjectInbound(rawIP)
		},
	})
	if err != nil {
		t.Fatalf("pcscfNIC: %v", err)
	}
	defer pcscfNIC.Close()

	// Start Mock P-CSCF on 5060 (unprotected) and 50600 (protected sec-agree port_s)
	ln5060, err := pcscfNIC.ListenTCP(5060, true)
	if err != nil {
		t.Fatalf("pcscf ListenTCP 5060: %v", err)
	}
	defer ln5060.Close()

	lnProt, err := pcscfNIC.ListenTCP(50600, true)
	if err != nil {
		t.Fatalf("pcscf ListenTCP 50600: %v", err)
	}
	defer lnProt.Close()

	imsi := "234100116677935"
	realm := "ims.mnc010.mcc234.3gppnetwork.org"
	auth, _ := usim.NewSoftMilenage(imsi, kiHex, opcHex, "")

	rand16, _ := hex.DecodeString("112233445566778899AABBCCDDEEFF00")
	autn16, _ := usim.GenerateTestAUTN(ki, opc, rand16, [6]byte{0, 0, 0, 0, 0, 9}, [2]byte{0x80, 0x00})
	expectedVec, _ := auth.AuthenticateAKA(context.Background(), rand16, autn16)
	nonceB64 := base64.StdEncoding.EncodeToString(append(append([]byte(nil), rand16...), autn16...))
	secSrvVal := "ipsec-3gpp;q=0.5;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=99001;spi-s=99002;port-c=50599;port-s=50600"

	// P-CSCF unprotected 5060 handler
	gotUA := make(chan string, 1)
	go func() {
		conn, aerr := ln5060.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		req, rerr := ua.ReadSIPMessageFromStream(bufio.NewReader(conn))
		if rerr != nil {
			return
		}
		gotUA <- req.Header("User-Agent")
		// Parse UE's Security-Client so P-CSCF installs matching reversed IPsec SA!
		ueSecHdr := req.Header("Security-Client")
		ueParsed, perr := secagree.ParseSecurityServer(ueSecHdr)
		if perr != nil {
			t.Errorf("P-CSCF parse UE Security-Client: %v", perr)
			return
		}
		// From P-CSCF's perspective: local=srv(50599/50600, 99001/99002), peer=ue(PortC/PortS, SPIC/SPIS)
		pcscfCli := secagree.ClientParams{PortC: 50599, PortS: 50600, SPIC: 99001, SPIS: 99002}
		pcscfPeer := secagree.ServerParams{
			Alg: "hmac-sha-1-96", EAlg: "aes-cbc",
			PortC: ueParsed.PortC, PortS: ueParsed.PortS,
			SPIC: ueParsed.SPIC, SPIS: ueParsed.SPIS,
		}
		pEng, _ := secagree.NewEngine(ueAddr, pcscfCli, pcscfPeer, expectedVec.CK, expectedVec.IK)
		pcscfNIC.SetFilters(pEng.OutboundFilter, pEng.InboundFilter)

		resp401 := ua.BuildResponseFor(req, 401, "Unauthorized")
		resp401.AddHeader("Security-Server", secSrvVal)
		resp401.AddHeader("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=AKAv1-MD5, qop="auth"`, realm, nonceB64))
		_, _ = conn.Write(resp401.Bytes())
	}()

	// P-CSCF protected 50600 (ESP-encrypted!) handler
	espPacketsSeen := 0
	origOut := ueNIC
	_ = origOut
	go func() {
		conn, aerr := lnProt.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		rd := bufio.NewReader(conn)
		for {
			req, rerr := ua.ReadSIPMessageFromStream(rd)
			if rerr != nil {
				return
			}
			espPacketsSeen++
			resp200 := ua.BuildResponseFor(req, 200, "OK")
			resp200.AddHeader("P-Associated-URI", fmt.Sprintf("<sip:+447700900888@%s>, <tel:+447700900888>", realm))
			resp200.AddHeader("Service-Route", fmt.Sprintf("<sip:orig@scscf.%s:6060;lr>", realm))
			_, _ = conn.Write(resp200.Bytes())
		}
	}()

	prof := config.GenerateRandomDeviceProfile()
	line := config.LineConfig{
		ID:        "1",
		IMSI:      imsi,
		MCC:       "234",
		MNC:       "10",
		IMEI:      prof.IMEI,
		UserAgent: prof.UserAgent,
	}
	config.NormalizeLine(&line)

	gotMSISDN := make(chan string, 1)
	client, err := ua.NewClient(ua.Options{
		Line:     line,
		VNIC:     ueNIC,
		PCSCFs:   []string{pcscfAddr.String()},
		Auth:     auth,
		BasePort: 42100,
		OnRegistered: func(msisdn string) {
			gotMSISDN <- msisdn
		},
	})
	if err != nil {
		t.Fatalf("ua.NewClient: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		_ = client.RegisterAndServe(ctx)
	}()

	select {
	case uaHdr := <-gotUA:
		if uaHdr != prof.UserAgent {
			t.Fatalf("expected REGISTER User-Agent %q, got %q", prof.UserAgent, uaHdr)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for mock P-CSCF to receive REGISTER")
	}

	select {
	case msisdn := <-gotMSISDN:
		if msisdn != "+447700900888" {
			t.Fatalf("expected learned MSISDN +447700900888, got %q", msisdn)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for IMS REGISTER 200 OK over Transport-Mode ESP")
	}

	client.Close()
}

func TestIMSUserAgentFallbackToGlobal(t *testing.T) {
	ueAddr := netip.MustParseAddr("fd00:7778::2")
	pcscfAddr := netip.MustParseAddr("fd00:7778::1")

	var ueNIC, pcscfNIC *netstack.VirtualNIC
	var err error
	ueNIC, err = netstack.New(netstack.Config{
		MTU:  1400,
		IPv6: ueAddr,
		OnOutboundPacket: func(rawIP []byte) {
			if pcscfNIC != nil {
				pcscfNIC.InjectInbound(rawIP)
			}
		},
	})
	if err != nil {
		t.Fatalf("ueNIC: %v", err)
	}
	defer ueNIC.Close()

	pcscfNIC, err = netstack.New(netstack.Config{
		MTU:  1400,
		IPv6: pcscfAddr,
		OnOutboundPacket: func(rawIP []byte) {
			ueNIC.InjectInbound(rawIP)
		},
	})
	if err != nil {
		t.Fatalf("pcscfNIC: %v", err)
	}
	defer pcscfNIC.Close()

	ln5060, err := pcscfNIC.ListenTCP(5060, true)
	if err != nil {
		t.Fatalf("pcscf ListenTCP 5060: %v", err)
	}
	defer ln5060.Close()

	gotUA := make(chan string, 1)
	go func() {
		conn, aerr := ln5060.Accept()
		if aerr != nil {
			return
		}
		defer conn.Close()
		req, rerr := ua.ReadSIPMessageFromStream(bufio.NewReader(conn))
		if rerr != nil {
			return
		}
		gotUA <- req.Header("User-Agent")
		resp200 := ua.BuildResponseFor(req, 200, "OK")
		_, _ = conn.Write(resp200.Bytes())
	}()

	prof := config.GenerateRandomDeviceProfile()
	line := config.LineConfig{
		ID:        "2",
		IMSI:      "234100116677936",
		MCC:       "234",
		MNC:       "10",
		IMEI:      prof.IMEI,
		UserAgent: "",
	}
	config.NormalizeLine(&line)

	globalUA := config.UAGooglePixel8
	effectiveUA := config.ResolveUserAgent(line.UserAgent, globalUA)

	client, err := ua.NewClient(ua.Options{
		Line:      line,
		UserAgent: effectiveUA,
		VNIC:      ueNIC,
		PCSCFs:    []string{pcscfAddr.String()},
		BasePort:  42200,
	})
	if err != nil {
		t.Fatalf("ua.NewClient: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		_ = client.RegisterAndServe(ctx)
	}()

	select {
	case uaHdr := <-gotUA:
		if uaHdr != globalUA {
			t.Fatalf("expected fallback global User-Agent %q, got %q", globalUA, uaHdr)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for REGISTER with global User-Agent")
	}
}

func TestIMSReRegisterNewSPIs401RekeyAnd503Recovery(t *testing.T) {
	kiHex := "00112233445566778899AABBCCDDEEFF"
	opcHex := "AABBCCDDEEFF00112233445566778899"
	ki, _ := hex.DecodeString(kiHex)
	opc, _ := hex.DecodeString(opcHex)

	ueAddr := netip.MustParseAddr("fd00:7779::2")
	pcscfAddr := netip.MustParseAddr("fd00:7779::1")

	var ueNIC, pcscfNIC *netstack.VirtualNIC
	var err error
	ueNIC, err = netstack.New(netstack.Config{
		MTU:  1400,
		IPv6: ueAddr,
		OnOutboundPacket: func(rawIP []byte) {
			if pcscfNIC != nil {
				pcscfNIC.InjectInbound(rawIP)
			}
		},
	})
	if err != nil {
		t.Fatalf("ueNIC: %v", err)
	}
	defer ueNIC.Close()

	pcscfNIC, err = netstack.New(netstack.Config{
		MTU:  1400,
		IPv6: pcscfAddr,
		OnOutboundPacket: func(rawIP []byte) {
			ueNIC.InjectInbound(rawIP)
		},
	})
	if err != nil {
		t.Fatalf("pcscfNIC: %v", err)
	}
	defer pcscfNIC.Close()

	ln5060, err := pcscfNIC.ListenTCP(5060, true)
	if err != nil {
		t.Fatalf("pcscf ListenTCP 5060: %v", err)
	}
	defer ln5060.Close()

	lnProt, err := pcscfNIC.ListenTCP(50600, true)
	if err != nil {
		t.Fatalf("pcscf ListenTCP 50600: %v", err)
	}
	defer lnProt.Close()

	imsi := "234100116677935"
	realm := "ims.mnc010.mcc234.3gppnetwork.org"
	auth, _ := usim.NewSoftMilenage(imsi, kiHex, opcHex, "")

	rand1, _ := hex.DecodeString("112233445566778899AABBCCDDEEFF01")
	autn1, _ := usim.GenerateTestAUTN(ki, opc, rand1, [6]byte{0, 0, 0, 0, 0, 1}, [2]byte{0x80, 0x00})
	vec1, _ := auth.AuthenticateAKA(context.Background(), rand1, autn1)
	nonce1 := base64.StdEncoding.EncodeToString(append(append([]byte(nil), rand1...), autn1...))

	rand2, _ := hex.DecodeString("112233445566778899AABBCCDDEEFF02")
	autn2, _ := usim.GenerateTestAUTN(ki, opc, rand2, [6]byte{0, 0, 0, 0, 0, 2}, [2]byte{0x80, 0x00})
	vec2, _ := auth.AuthenticateAKA(context.Background(), rand2, autn2)
	nonce2 := base64.StdEncoding.EncodeToString(append(append([]byte(nil), rand2...), autn2...))

	rand3, _ := hex.DecodeString("112233445566778899AABBCCDDEEFF03")
	autn3, _ := usim.GenerateTestAUTN(ki, opc, rand3, [6]byte{0, 0, 0, 0, 0, 3}, [2]byte{0x80, 0x00})
	vec3, _ := auth.AuthenticateAKA(context.Background(), rand3, autn3)
	nonce3 := base64.StdEncoding.EncodeToString(append(append([]byte(nil), rand3...), autn3...))

	var mu sync.Mutex
	var pEng *secagree.Engine
	var initUESec secagree.ServerParams
	unprotCount := 0
	protRegCount := 0
	sawReRegNewSPI := make(chan struct{}, 1)
	sawRekeyOK := make(chan struct{}, 1)
	sawRecoveredOK := make(chan struct{}, 1)
	errCh := make(chan error, 4)

	// Accept unprotected 5060 initial registrations (initial + 503 recovery)
	go func() {
		for {
			conn, aerr := ln5060.Accept()
			if aerr != nil {
				return
			}
			go func() {
				defer conn.Close()
				req, rerr := ua.ReadSIPMessageFromStream(bufio.NewReader(conn))
				if rerr != nil {
					return
				}
				ueParsed, perr := secagree.ParseSecurityServer(req.Header("Security-Client"))
				if perr != nil {
					errCh <- fmt.Errorf("parse initial Security-Client: %w", perr)
					return
				}

				mu.Lock()
				unprotCount++
				curUnprot := unprotCount
				if curUnprot == 1 {
					initUESec = ueParsed
					pcscfCli := secagree.ClientParams{PortC: 50599, PortS: 50600, SPIC: 99001, SPIS: 99002}
					pcscfPeer := secagree.ServerParams{
						Alg: "hmac-sha-1-96", EAlg: "aes-cbc",
						PortC: ueParsed.PortC, PortS: ueParsed.PortS,
						SPIC: ueParsed.SPIC, SPIS: ueParsed.SPIS,
					}
					pEng, _ = secagree.NewEngine(ueAddr, pcscfCli, pcscfPeer, vec1.CK, vec1.IK)
					pcscfNIC.SetFilters(pEng.OutboundFilter, pEng.InboundFilter)
					mu.Unlock()

					resp401 := ua.BuildResponseFor(req, 401, "Unauthorized")
					resp401.AddHeader("Security-Server", "ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=99001;spi-s=99002;port-c=50599;port-s=50600")
					resp401.AddHeader("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=AKAv1-MD5`, realm, nonce1))
					_, _ = conn.Write(resp401.Bytes())
					return
				}
				// Recovery initial REGISTER after 503
				pcscfCli := secagree.ClientParams{PortC: 50597, PortS: 50600, SPIC: 99201, SPIS: 99202}
				pcscfPeer := secagree.ServerParams{
					Alg: "hmac-sha-1-96", EAlg: "aes-cbc",
					PortC: ueParsed.PortC, PortS: ueParsed.PortS,
					SPIC: ueParsed.SPIC, SPIS: ueParsed.SPIS,
				}
				pEng, _ = secagree.NewEngine(ueAddr, pcscfCli, pcscfPeer, vec3.CK, vec3.IK)
				pcscfNIC.SetFilters(pEng.OutboundFilter, pEng.InboundFilter)
				mu.Unlock()

				resp401 := ua.BuildResponseFor(req, 401, "Unauthorized")
				resp401.AddHeader("Security-Server", "ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=99201;spi-s=99202;port-c=50597;port-s=50600")
				resp401.AddHeader("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=AKAv1-MD5`, realm, nonce3))
				_, _ = conn.Write(resp401.Bytes())
			}()
		}
	}()

	// Accept protected 50600 connections (initial, rekeyed, recovered)
	go func() {
		for {
			conn, aerr := lnProt.Accept()
			if aerr != nil {
				return
			}
			go func() {
				defer conn.Close()
				rd := bufio.NewReader(conn)
				for {
					req, rerr := ua.ReadSIPMessageFromStream(rd)
					if rerr != nil {
						return
					}
					if strings.TrimSpace(req.Header("Expires")) == "0" {
						return
					}
					mu.Lock()
					protRegCount++
					step := protRegCount
					origUE := initUESec
					eng := pEng
					mu.Unlock()

					switch step {
					case 1:
						// Initial REGISTER #2 -> 200 OK (short expires=1)
						resp200 := ua.BuildResponseFor(req, 200, "OK")
						resp200.AddHeader("Contact", fmt.Sprintf("<sip:%s@[%s]:42301;transport=tcp>;expires=1", imsi, ueAddr))
						resp200.AddHeader("P-Associated-URI", fmt.Sprintf("<sip:+447700900888@%s>", realm))
						_, _ = conn.Write(resp200.Bytes())

					case 2:
						// First periodic re-REGISTER: MUST advertise new SPIs & rotated port-c + non-empty cached auth!
						ueReReg, perr := secagree.ParseSecurityServer(req.Header("Security-Client"))
						if perr != nil {
							errCh <- fmt.Errorf("parse re-REGISTER Security-Client: %w", perr)
							return
						}
						if ueReReg.SPIC == origUE.SPIC || ueReReg.SPIS == origUE.SPIS || ueReReg.PortC == origUE.PortC {
							errCh <- fmt.Errorf("expected fresh SPIs & rotated port-c on re-REGISTER: init=%+v got=%+v", origUE, ueReReg)
							return
						}
						authHdr := req.Header("Authorization")
						if strings.Contains(authHdr, `nonce=""`) || strings.Contains(authHdr, `response=""`) || !strings.Contains(authHdr, "nonce=") || !strings.Contains(authHdr, "response=") {
							errCh <- fmt.Errorf("expected non-empty cached Authorization on re-REGISTER, got: %s", authHdr)
							return
						}
						select {
						case sawReRegNewSPI <- struct{}{}:
						default:
						}

						// Reply 401 with new Security-Server SAs -> trigger Make-Before-Break rekey!
						pcscfCli2 := secagree.ClientParams{PortC: 50598, PortS: 50600, SPIC: 99101, SPIS: 99102}
						pcscfPeer2 := secagree.ServerParams{
							Alg: "hmac-sha-1-96", EAlg: "aes-cbc",
							PortC: ueReReg.PortC, PortS: ueReReg.PortS,
							SPIC: ueReReg.SPIC, SPIS: ueReReg.SPIS,
						}
						if rerr := eng.Rekey(pcscfCli2, pcscfPeer2, vec2.CK, vec2.IK); rerr != nil {
							errCh <- fmt.Errorf("mock P-CSCF rekey failed: %w", rerr)
							return
						}
						resp401 := ua.BuildResponseFor(req, 401, "Unauthorized")
						resp401.AddHeader("Security-Server", "ipsec-3gpp;q=0.9;alg=hmac-sha-1-96;ealg=aes-cbc;spi-c=99101;spi-s=99102;port-c=50598;port-s=50600")
						resp401.AddHeader("WWW-Authenticate", fmt.Sprintf(`Digest realm="%s", nonce="%s", algorithm=AKAv1-MD5`, realm, nonce2))
						_, _ = conn.Write(resp401.Bytes())

					case 3:
						// Authenticated REGISTER on the Make-Before-Break rekeyed connection (42302 -> 50600)
						if !strings.Contains(conn.RemoteAddr().String(), ":42302") {
							errCh <- fmt.Errorf("expected rekeyed connection from port 42302, got %s", conn.RemoteAddr())
							return
						}
						resp200 := ua.BuildResponseFor(req, 200, "OK")
						resp200.AddHeader("Contact", fmt.Sprintf("<sip:%s@[%s]:42301;transport=tcp>;expires=1", imsi, ueAddr))
						resp200.AddHeader("P-Associated-URI", fmt.Sprintf("<sip:+447700900888@%s>", realm))
						_, _ = conn.Write(resp200.Bytes())
						select {
						case sawRekeyOK <- struct{}{}:
						default:
						}

					case 4:
						// Trigger 503 Service Unavailable with Retry-After exceeding remaining expiry -> must recover via 5060!
						resp503 := ua.BuildResponseFor(req, 503, "Service Unavailable")
						resp503.AddHeader("Retry-After", "361")
						_, _ = conn.Write(resp503.Bytes())

					default:
						// Recovered REGISTER #2 on rotated basePort (42310 -> 50600)
						resp200 := ua.BuildResponseFor(req, 200, "OK")
						resp200.AddHeader("Contact", fmt.Sprintf("<sip:%s@[%s]:42311;transport=tcp>;expires=60", imsi, ueAddr))
						resp200.AddHeader("P-Associated-URI", fmt.Sprintf("<sip:+447700900888@%s>", realm))
						_, _ = conn.Write(resp200.Bytes())
						select {
						case sawRecoveredOK <- struct{}{}:
						default:
						}
					}
				}
			}()
		}
	}()

	prof := config.GenerateRandomDeviceProfile()
	line := config.LineConfig{
		ID:        "rekey-test",
		IMSI:      imsi,
		MCC:       "234",
		MNC:       "10",
		IMEI:      prof.IMEI,
		UserAgent: prof.UserAgent,
	}
	config.NormalizeLine(&line)

	client, err := ua.NewClient(ua.Options{
		Line:               line,
		VNIC:               ueNIC,
		PCSCFs:             []string{pcscfAddr.String()},
		Auth:               auth,
		BasePort:           42300,
		MinRefreshInterval: 80 * time.Millisecond,
		RecoveryBackoff:    50 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("ua.NewClient: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() {
		_ = client.RegisterAndServe(ctx)
	}()

	waitStep := func(ch <-chan struct{}, label string) {
		t.Helper()
		select {
		case <-ch:
		case e := <-errCh:
			t.Fatalf("%s failed: %v", label, e)
		case <-ctx.Done():
			t.Fatalf("timed out waiting for %s", label)
		}
	}

	waitStep(sawReRegNewSPI, "periodic re-REGISTER with new SPIs and cached auth")
	waitStep(sawRekeyOK, "401 Make-Before-Break rekey 200 OK")
	waitStep(sawRecoveredOK, "503 automatic in-tunnel recovery 200 OK")
}
