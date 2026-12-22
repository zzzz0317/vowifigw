package media

import (
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestParseSDPAndBuildIMSSDPAnswerMavenirO2(t *testing.T) {
	offer := strings.Join([]string{
		"v=0",
		"o=ccs-0-615-8 06128813553661 519297403 IN IP6 2a03:dd00:1f81:810::25",
		"s=-",
		"c=IN IP6 2a03:dd00:1f81:810::25",
		"b=AS:49",
		"b=RS:612",
		"b=RR:1837",
		"t=0 0",
		"a=sendrecv",
		"m=audio 11384 RTP/AVP 96 97 99 100 112 98",
		"b=AS:49",
		"b=RS:612",
		"b=RR:1837",
		"a=ptime:20",
		"a=maxptime:40",
		"a=rtpmap:96 AMR/8000",
		"a=fmtp:96 mode-set=0,2,4,7;mode-change-period=2;mode-change-neighbor=1;mode-change-capability=2;max-red=0",
		"a=rtpmap:97 AMR/8000",
		"a=fmtp:97 mode-set=7;max-red=0",
		"a=rtpmap:99 AMR-WB/16000",
		"a=rtpmap:100 AMR/8000",
		"a=rtpmap:112 EVS/16000",
		"a=rtpmap:98 telephone-event/8000",
		"a=fmtp:98 0-15",
	}, "\r\n")

	info, err := ParseSDP(offer)
	if err != nil {
		t.Fatalf("ParseSDP: %v", err)
	}
	if info.AMRPayload != 96 {
		t.Fatalf("expected AMRPayload 96, got %d", info.AMRPayload)
	}
	if info.OctetAligned {
		t.Fatalf("expected OctetAligned=false, got true")
	}
	if info.DTMFPayload != 98 {
		t.Fatalf("expected DTMFPayload 98, got %d", info.DTMFPayload)
	}
	if info.MaxPTime != 40 {
		t.Fatalf("expected MaxPTime 40, got %d", info.MaxPTime)
	}

	ans := BuildIMSSDPAnswer(netip.MustParseAddr("2a03:dd00:13d8::1"), 37002, info)
	for _, want := range []string{
		"m=audio 37002 RTP/AVP 96 98",
		"a=fmtp:96 mode-set=0,2,4,7;",
		"a=rtpmap:98 telephone-event/8000",
		"a=fmtp:98 0-15",
		"a=maxptime:40",
	} {
		if !strings.Contains(ans, want) {
			t.Fatalf("answer missing %q:\n%s", want, ans)
		}
	}
	for _, forbid := range []string{"101", "maxptime:240"} {
		if strings.Contains(ans, forbid) {
			t.Fatalf("answer must not contain %q:\n%s", forbid, ans)
		}
	}
}

func TestParseSDPOctetAlignOnlyChecksChosenPTAndNoDTMF(t *testing.T) {
	offer := strings.Join([]string{
		"v=0",
		"c=IN IP6 2a03::2",
		"m=audio 10000 RTP/AVP 96 97",
		"a=rtpmap:96 AMR/8000",
		"a=fmtp:96 mode-set=0,2,4;octet-align=0",
		"a=rtpmap:97 AMR/8000",
		"a=fmtp:97 mode-set=7;octet-align=1",
	}, "\r\n")

	info, err := ParseSDP(offer)
	if err != nil {
		t.Fatalf("ParseSDP: %v", err)
	}
	if info.AMRPayload != 97 || !info.OctetAligned {
		t.Fatalf("expected PT 97 octet-aligned (mode 7 preferred), got pt=%d oa=%v", info.AMRPayload, info.OctetAligned)
	}
	if info.DTMFPayload != 0 {
		t.Fatalf("expected DTMFPayload 0 when absent, got %d", info.DTMFPayload)
	}
	ans := BuildIMSSDPAnswer(netip.MustParseAddr("2a03::1"), 35000, info)
	if !strings.Contains(ans, "m=audio 35000 RTP/AVP 97\r\n") || strings.Contains(ans, "telephone-event") {
		t.Fatalf("unexpected answer without DTMF:\n%s", ans)
	}
}

func TestParseHighestAMRMode(t *testing.T) {
	if got := ParseHighestAMRMode("mode-set=0,2,4"); got != 4 {
		t.Fatalf("expected 4, got %d", got)
	}
	if got := ParseHighestAMRMode("mode-set=0,2,4,7;max-red=0"); got != 7 {
		t.Fatalf("expected 7, got %d", got)
	}
	if got := ParseHighestAMRMode("max-red=0"); got != 7 {
		t.Fatalf("expected default 7, got %d", got)
	}
}

func testRTPPacket(pt byte, ssrc uint32, payload []byte) []byte {
	pkt := make([]byte, 12+len(payload))
	pkt[0] = 0x80
	pkt[1] = pt
	binary.BigEndian.PutUint32(pkt[8:12], ssrc)
	copy(pkt[12:], payload)
	return pkt
}

func TestParseRTPPacketValidation(t *testing.T) {
	pt, payload, ssrc, ok := ParseRTPPacket(testRTPPacket(96, 0x11223344, []byte{1, 2, 3}), 96, 101)
	if !ok || pt != 96 || ssrc != 0x11223344 || string(payload) != "\x01\x02\x03" {
		t.Fatalf("valid RTP parse failed: pt=%d ssrc=%08x payload=%x ok=%v", pt, ssrc, payload, ok)
	}
	badVersion := testRTPPacket(96, 1, []byte{1})
	badVersion[0] = 0x40
	if _, _, _, ok := ParseRTPPacket(badVersion, 96); ok {
		t.Fatal("RTPv1 packet accepted")
	}
	if _, _, _, ok := ParseRTPPacket(testRTPPacket(8, 1, []byte{1}), 96, 101); ok {
		t.Fatal("disallowed payload type accepted")
	}
	withCSRC := make([]byte, 16+2)
	withCSRC[0] = 0x81 // V=2, CC=1
	withCSRC[1] = 96
	binary.BigEndian.PutUint32(withCSRC[8:12], 7)
	_, payload, _, ok = ParseRTPPacket(withCSRC, 96)
	if !ok || len(payload) != 2 {
		t.Fatalf("CSRC header handling failed: payload len %d ok=%v", len(payload), ok)
	}
}

func TestRTPPeerAllowed(t *testing.T) {
	target := &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4000}
	if !RTPPeerAllowed(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4000}, target) {
		t.Fatal("expected peer was rejected")
	}
	if RTPPeerAllowed(&net.UDPAddr{IP: net.ParseIP("192.0.2.11"), Port: 4000}, target) {
		t.Fatal("different IP was accepted")
	}
	if RTPPeerAllowed(&net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4001}, target) {
		t.Fatal("different port was accepted")
	}
}

func TestRTPBridgeLANSources(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	b := &RTPBridge{
		lanAllowedIPs: map[netip.Addr]struct{}{netip.MustParseAddr("10.0.0.2"): {}},
		lanDTMFPT:     101,
		logger:        logger,
	}
	allowed := &net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 5000}
	attacker := &net.UDPAddr{IP: net.ParseIP("10.0.0.3"), Port: 5000}

	// Malformed RTP from an allowed source must not latch the media target.
	if _, _, ok := b.acceptLANPacket(allowed, []byte{0x80, 0x00}); ok {
		t.Fatal("malformed RTP was accepted")
	}
	if b.currentLANTarget() != nil {
		t.Fatal("malformed RTP latched the LAN target")
	}
	if _, _, ok := b.acceptLANPacket(allowed, testRTPPacket(0, 0x1234, []byte{0xaa})); !ok {
		t.Fatal("valid RTP from allowed source rejected")
	}
	if got := b.currentLANTarget(); got == nil || got.String() != "10.0.0.2:5000" {
		t.Fatalf("unexpected lower target: %v", got)
	}
	if _, _, ok := b.acceptLANPacket(attacker, testRTPPacket(0, 0x1234, []byte{0xaa})); ok {
		t.Fatal("RTP from attacker IP accepted")
	}
	if got := b.currentLANTarget(); got == nil || got.String() != "10.0.0.2:5000" {
		t.Fatalf("attacker changed media target: %v", got)
	}
	// NAT port drift from the same IP/SSRC is allowed and re-latched.
	if _, _, ok := b.acceptLANPacket(&net.UDPAddr{IP: net.ParseIP("10.0.0.2"), Port: 6000}, testRTPPacket(0, 0x1234, []byte{0xaa})); !ok {
		t.Fatal("NAT port drift from allowed IP rejected")
	}
	if got := b.currentLANTarget(); got == nil || got.String() != "10.0.0.2:6000" {
		t.Fatalf("expected NAT port update, got %v", got)
	}
	if _, _, ok := b.acceptLANPacket(allowed, testRTPPacket(0, 0x5678, []byte{0xaa})); ok {
		t.Fatal("RTP with different SSRC accepted")
	}
	if _, _, ok := b.acceptLANPacket(allowed, testRTPPacket(8, 0x1234, []byte{0xaa})); ok {
		t.Fatal("RTP with disallowed payload type accepted")
	}
}

func TestRTPBridgeIMSSources(t *testing.T) {
	b := &RTPBridge{
		imsTarget: &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4000},
		imsAMRPT:  96,
		imsDTMFPT: 101,
		logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	valid := &net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4000}
	if _, _, ok := b.acceptIMSPacket(valid, testRTPPacket(96, 0x2222, []byte{1})); !ok {
		t.Fatal("valid IMS RTP rejected")
	}
	if _, _, ok := b.acceptIMSPacket(&net.UDPAddr{IP: net.ParseIP("2001:db8::2"), Port: 4000}, testRTPPacket(96, 0x2222, []byte{1})); ok {
		t.Fatal("IMS RTP with wrong IP accepted")
	}
	if _, _, ok := b.acceptIMSPacket(&net.UDPAddr{IP: net.ParseIP("2001:db8::1"), Port: 4001}, testRTPPacket(96, 0x2222, []byte{1})); ok {
		t.Fatal("IMS RTP with wrong port accepted")
	}
	if _, _, ok := b.acceptIMSPacket(valid, testRTPPacket(8, 0x2222, []byte{1})); ok {
		t.Fatal("IMS RTP with wrong payload type accepted")
	}
	if _, _, ok := b.acceptIMSPacket(valid, testRTPPacket(96, 0x3333, []byte{1})); ok {
		t.Fatal("IMS RTP with different SSRC accepted")
	}
	if _, _, ok := b.acceptIMSPacket(valid, testRTPPacket(101, 0x2222, []byte{1, 2, 3, 4})); !ok {
		t.Fatal("IMS DTMF RTP from same peer rejected")
	}
}

func TestBuildIMSSDPIncludesPreconditions(t *testing.T) {
	sdp := BuildIMSSDP(netip.MustParseAddr("2a03:dd00::1"), 37002, 96, false)
	for _, want := range []string{
		"a=curr:qos local sendrecv",
		"a=curr:qos remote none",
		"a=des:qos mandatory local sendrecv",
		"a=des:qos optional remote sendrecv",
	} {
		if !strings.Contains(sdp, want) {
			t.Fatalf("SDP offer missing %q:\n%s", want, sdp)
		}
	}
}
