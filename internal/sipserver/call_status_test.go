package sipserver

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/netstack"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
	"github.com/zzzz0317/vowifigw/internal/store"
)

func newCallStatusTestServer(t *testing.T) (*Server, *store.Store, config.LineConfig, *LineBridge, *capturePeer) {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	lineCfg := config.LineConfig{
		ID:          "1",
		Name:        "Test Line",
		Enabled:     true,
		IMSI:        "302220123456789",
		MCC:         "302",
		MNC:         "220",
		SIPAccounts: []config.SIPAccount{{Username: testSIPUser, Password: testSIPPassword}},
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Server.AdvertiseAddress = "127.0.0.1"
		c.SIP.ListenUDP = ""
		c.SIP.ListenTCP = ""
		c.SIP.ListenTLS = ""
		c.SIP.RoutingMode = "account"
		c.SIP.RTPPortStart = 20000
		c.SIP.RTPPortEnd = 20400
		c.Lines = []config.LineConfig{lineCfg}
	})

	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open sqlite: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	vnic, err := netstack.New(netstack.Config{
		MTU:              1400,
		IPv4:             netip.MustParseAddr("10.0.0.2"),
		OnOutboundPacket: func([]byte) {},
	})
	if err != nil {
		t.Fatalf("netstack.New: %v", err)
	}
	t.Cleanup(func() { _ = vnic.Close() })

	imsCli, err := ua.NewClient(ua.Options{
		Line:   lineCfg,
		VNIC:   vnic,
		PCSCFs: []string{"10.0.0.1"},
	})
	if err != nil {
		t.Fatalf("ua.NewClient: %v", err)
	}

	lb := &LineBridge{
		Line: lineCfg,
		IMS:  imsCli,
		VNIC: vnic,
	}

	s := NewServer(cfgMgr, db, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)
	s.RegisterActiveLine(lb)

	peer := newCapturePeer()
	s.mu.Lock()
	s.contacts[testSIPUser] = &registeredContact{
		Username:  testSIPUser,
		LineID:    lineCfg.ID,
		Peer:      peer,
		UpdatedAt: time.Now(),
	}
	s.mu.Unlock()
	return s, db, lineCfg, lb, peer
}

func makeInboundIMSInvite(callID, caller, realm string) *ua.Message {
	sdp := "v=0\r\n" +
		"o=- 1 1 IN IP4 10.0.0.1\r\n" +
		"s=VoWiFi\r\n" +
		"c=IN IP4 10.0.0.1\r\n" +
		"t=0 0\r\n" +
		"m=audio 40000 RTP/AVP 96 101\r\n" +
		"a=rtpmap:96 AMR/8000\r\n" +
		"a=fmtp:96 octet-align=1\r\n" +
		"a=rtpmap:101 telephone-event/8000\r\n" +
		"a=sendrecv\r\n"
	inv := &ua.Message{
		Method:     "INVITE",
		RequestURI: fmt.Sprintf("sip:302220123456789@%s", realm),
		Body:       []byte(sdp),
	}
	inv.AddHeader("Via", "SIP/2.0/TCP 10.0.0.1:5060;branch=z9hG4bKims1")
	inv.AddHeader("From", fmt.Sprintf("<sip:%s@%s>;tag=ims-from-tag", caller, realm))
	inv.AddHeader("To", fmt.Sprintf("<sip:302220123456789@%s>", realm))
	inv.AddHeader("Contact", "<sip:tas@10.0.0.1:5060;transport=tcp>")
	inv.AddHeader("Call-ID", callID)
	inv.AddHeader("CSeq", "1 INVITE")
	inv.AddHeader("Content-Type", "application/sdp")
	return inv
}

func TestInboundAnsweredBySIPAndEnded(t *testing.T) {
	s, db, lineCfg, lb, peer := newCallStatusTestServer(t)
	var ringCalled bool
	s.SetBrowserRingCallback(func(callID, lineID, caller string) {
		ringCalled = true
	})

	inv := makeInboundIMSInvite("ims-in-sip-1", "+447700900111", lineCfg.IMSRealm())
	var imsReplies []*ua.Message
	s.HandleInboundIMSRequest(lineCfg, lb, inv, func(resp *ua.Message) error {
		imsReplies = append(imsReplies, resp)
		return nil
	})
	if !ringCalled {
		t.Fatal("expected browser ring callback to fire")
	}

	active := s.ActiveCalls()
	if len(active) != 1 || active[0].State != "ringing" || active[0].Direction != "in" || active[0].AnsweredAt != nil {
		t.Fatalf("unexpected ringing snapshot: %+v", active)
	}

	lanInv := peer.lastResponse()
	if lanInv == nil || lanInv.Method != "INVITE" {
		t.Fatalf("expected outbound LAN INVITE, got %+v", lanInv)
	}

	lan200 := ua.BuildResponseForWithTag(lanInv, 200, "OK", "sip-local-tag")
	lan200.AddHeader("Contact", "<sip:alice@127.0.0.1:5070>")
	lan200.AddHeader("Content-Type", "application/sdp")
	lan200.Body = []byte(
		"v=0\r\n" +
			"o=- 2 2 IN IP4 127.0.0.1\r\n" +
			"s=SIP\r\n" +
			"c=IN IP4 127.0.0.1\r\n" +
			"t=0 0\r\n" +
			"m=audio 42000 RTP/AVP 0\r\n" +
			"a=rtpmap:0 PCMU/8000\r\n" +
			"a=sendrecv\r\n",
	)
	s.handleLocalSIPResponse(lan200)

	s.mu.RLock()
	_, stillHasBrowserSink := s.browserSinks[inv.CallID()]
	s.mu.RUnlock()
	if stillHasBrowserSink {
		t.Fatal("expected browserSink to be cleared after SIP answered")
	}

	active = s.ActiveCalls()
	if len(active) != 1 || active[0].State != "connected" || active[0].Via != "sip" || active[0].AnsweredAt == nil {
		t.Fatalf("unexpected connected snapshot after SIP answer: %+v", active)
	}

	calls, err := db.ListCalls(context.Background(), "", 10)
	if err != nil || len(calls) != 1 {
		t.Fatalf("ListCalls err=%v len=%d", err, len(calls))
	}
	if calls[0].Status != "answered" || calls[0].Via != "sip" || calls[0].AnsweredAt == nil || calls[0].EndedAt != nil {
		t.Fatalf("unexpected DB record after SIP answer: %+v", calls[0])
	}

	s.teardownCallFromIMS(inv.CallID())
	if got := s.ActiveCalls(); len(got) != 0 {
		t.Fatalf("expected no active calls after IMS BYE, got %+v", got)
	}

	calls, err = db.ListCalls(context.Background(), "", 10)
	if err != nil || len(calls) != 1 {
		t.Fatalf("ListCalls after BYE err=%v len=%d", err, len(calls))
	}
	if calls[0].Status != "ended" || calls[0].Via != "sip" || calls[0].AnsweredAt == nil || calls[0].EndedAt == nil {
		t.Fatalf("unexpected DB record after BYE: %+v", calls[0])
	}
}

func TestInboundAnsweredByBrowserCancelsRingingSIP(t *testing.T) {
	s, db, lineCfg, lb, peer := newCallStatusTestServer(t)
	s.SetBrowserRingCallback(func(string, string, string) {})

	inv := makeInboundIMSInvite("ims-in-browser-1", "+447700900222", lineCfg.IMSRealm())
	s.HandleInboundIMSRequest(lineCfg, lb, inv, func(*ua.Message) error { return nil })

	lanInv := peer.lastResponse()
	if lanInv == nil || lanInv.Method != "INVITE" {
		t.Fatalf("expected outbound LAN INVITE, got %+v", lanInv)
	}

	answeredAt, err := s.AnswerFromBrowser(inv.CallID(), nil, nil)
	if err != nil {
		t.Fatalf("AnswerFromBrowser: %v", err)
	}
	if answeredAt.IsZero() {
		t.Fatal("expected non-zero answeredAt")
	}

	lastMsg := peer.lastResponse()
	if lastMsg == nil || lastMsg.Method != "CANCEL" {
		t.Fatalf("expected CANCEL sent to LAN SIP peer, got %+v", lastMsg)
	}

	active := s.ActiveCalls()
	if len(active) != 1 || active[0].State != "connected" || active[0].Via != "browser" || active[0].AnsweredAt == nil {
		t.Fatalf("unexpected connected snapshot after browser answer: %+v", active)
	}

	calls, err := db.ListCalls(context.Background(), "", 10)
	if err != nil || len(calls) != 1 {
		t.Fatalf("ListCalls err=%v len=%d", err, len(calls))
	}
	if calls[0].Status != "answered" || calls[0].Via != "browser" || calls[0].AnsweredAt == nil || calls[0].EndedAt != nil {
		t.Fatalf("unexpected DB record after browser answer: %+v", calls[0])
	}
	s.HangupBrowserCall(inv.CallID())
}

func TestInboundCancelledByIMSWhileRinging(t *testing.T) {
	s, db, lineCfg, lb, peer := newCallStatusTestServer(t)
	s.SetBrowserRingCallback(func(string, string, string) {})

	inv := makeInboundIMSInvite("ims-in-cancel-1", "+447700900333", lineCfg.IMSRealm())
	s.HandleInboundIMSRequest(lineCfg, lb, inv, func(*ua.Message) error { return nil })

	lanInv := peer.lastResponse()
	if lanInv == nil || lanInv.Method != "INVITE" {
		t.Fatalf("expected outbound LAN INVITE, got %+v", lanInv)
	}

	s.teardownCallFromIMS(inv.CallID())

	lastMsg := peer.lastResponse()
	if lastMsg == nil || lastMsg.Method != "CANCEL" {
		t.Fatalf("expected CANCEL sent to LAN SIP peer on IMS cancel, got %+v", lastMsg)
	}
	if got := s.ActiveCalls(); len(got) != 0 {
		t.Fatalf("expected empty ActiveCalls after IMS cancel, got %+v", got)
	}

	calls, err := db.ListCalls(context.Background(), "", 10)
	if err != nil || len(calls) != 1 {
		t.Fatalf("ListCalls err=%v len=%d", err, len(calls))
	}
	if calls[0].Status != "missed" || calls[0].AnsweredAt != nil || calls[0].EndedAt == nil {
		t.Fatalf("unexpected DB record after IMS cancel: %+v", calls[0])
	}
}
