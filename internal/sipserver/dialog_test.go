package sipserver

import (
	"context"
	"testing"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/store"
)

func TestRemoteHangupBYEDialogHeaders(t *testing.T) {
	for _, tc := range []struct {
		name      string
		direction string
		wantFrom  string
		wantTo    string
		wantCSeq  string
		lanFrom   string
		lanTo     string
	}{
		{
			name:      "inbound IMS call",
			direction: "in",
			lanFrom:   "<sip:+19292601653@ims.example>;tag=gateway-local",
			lanTo:     "<sip:test@10.99.10.185>;tag=microsip-local",
			wantFrom:  "<sip:+19292601653@ims.example>;tag=gateway-local",
			wantTo:    "<sip:test@10.99.10.185>;tag=microsip-local",
			wantCSeq:  "2 BYE",
		},
		{
			name:      "outbound call from LAN client",
			direction: "out",
			lanFrom:   "<sip:test@10.99.10.185>;tag=microsip-local",
			lanTo:     "<sip:+19292601653@ims.example>;tag=gateway-local",
			wantFrom:  "<sip:+19292601653@ims.example>;tag=gateway-local",
			wantTo:    "<sip:test@10.99.10.185>;tag=microsip-local",
			wantCSeq:  "1 BYE",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newLocalSIPAuthTestServer(t, []config.SIPAccount{
				{Username: testSIPUser, Password: testSIPPassword},
			})
			s.cfgMgr.UpdateGlobal(func(c *config.Config) {
				c.Server.AdvertiseAddress = "10.99.10.185"
			})
			db, err := store.Open(":memory:")
			if err != nil {
				t.Fatalf("open store: %v", err)
			}
			defer db.Close()
			s.db = db
			callRec, err := db.AddCall(context.Background(), store.CallRecord{
				LineID: "1", IMSI: "302220123456789", Direction: tc.direction,
				Peer: "+19292601653", SIPCallID: "ims-call-id", Status: "answered",
			})
			if err != nil {
				t.Fatalf("AddCall: %v", err)
			}
			peer := newCapturePeer()
			ac := &activeCall{
				DBRecordID: callRec.ID,
				LineID:     "1",
				Direction:  tc.direction,
				IMSCallID:  "ims-call-id",
				LANCallID:  "lan-call-id",
				LANFrom:    tc.lanFrom,
				LANTo:      tc.lanTo,
				LANContact: "sip:test@10.99.10.233:54819;transport=udp",
				LANPeer:    peer,
			}
			s.mu.Lock()
			s.callsByIMS[ac.IMSCallID] = ac
			s.callsByLAN[ac.LANCallID] = ac
			s.mu.Unlock()

			s.teardownCallFromIMS(ac.IMSCallID)
			bye := peer.lastResponse()
			if bye == nil || bye.Method != "BYE" {
				t.Fatalf("expected BYE to LAN client, got %+v", bye)
			}
			if bye.RequestURI != "sip:test@10.99.10.233:54819;transport=udp" {
				t.Fatalf("BYE Request-URI = %q", bye.RequestURI)
			}
			if bye.Header("From") != tc.wantFrom || bye.Header("To") != tc.wantTo {
				t.Fatalf("BYE dialog headers reversed or wrong:\n From=%q want=%q\n To=%q want=%q",
					bye.Header("From"), tc.wantFrom, bye.Header("To"), tc.wantTo)
			}
			if bye.Header("CSeq") != tc.wantCSeq {
				t.Fatalf("BYE CSeq = %q, want %q", bye.Header("CSeq"), tc.wantCSeq)
			}
		})
	}
}
