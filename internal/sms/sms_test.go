package sms_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/ims/media"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
	"github.com/zzzz0317/vowifigw/internal/sms"
	"github.com/zzzz0317/vowifigw/internal/sms/tpdu"
	"github.com/zzzz0317/vowifigw/internal/store"
)

// TestConcatenatedLongSMSRoundTripGSM7AndUCS2 verifies multi-part UDH splitting and reassembly
// for both >160-char GSM-7 (including extension chars like €/{/}) and >70-char CJK/Emoji UCS-2!
func TestConcatenatedLongSMSRoundTripGSM7AndUCS2(t *testing.T) {
	cases := []struct {
		name string
		text string
	}{
		{
			name: "LongGSM7WithExtensionChars",
			text: strings.Repeat("VoWiFi Gateway v2 {zero-pcscd} [price: 99€] ", 6), // ~270 chars -> 2 GSM-7 parts
		},
		{
			name: "LongChineseAndEmojiUCS2",
			text: strings.Repeat("【VoWiFi多卡并发网关】支持Ubuntu 26.04免pcscd直连与长短信自动拼接🚀！", 3), // ~138 runes -> 3 UCS-2 parts
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rpPayloads, refs, err := tpdu.EncodeOutboundRPDATAMO("+447802002606", "+447700900123", tc.text, 10, 0x42)
			if err != nil {
				t.Fatalf("EncodeOutboundRPDATAMO failed: %v", err)
			}
			if len(rpPayloads) < 2 {
				t.Fatalf("expected multi-part concatenated SMS, got %d part", len(rpPayloads))
			}

			// Convert each MO RP-DATA SUBMIT TPDU into an MT RP-DATA DELIVER TPDU and feed OUT-OF-ORDER into sms.Engine!
			db, err := store.Open(":memory:")
			if err != nil {
				t.Fatalf("store.Open: %v", err)
			}
			defer db.Close()

			var mu sync.Mutex
			var delivered []store.MessageRecord
			eng := sms.NewEngine(db, nil, func(_ string, rec store.MessageRecord) {
				mu.Lock()
				delivered = append(delivered, rec)
				mu.Unlock()
			})

			line := config.LineConfig{ID: "line-1", IMSI: "234100116677935", MCC: "234", MNC: "10"}

			// Feed parts in REVERSE order (e.g. Part 3 -> Part 2 -> Part 1) to prove out-of-order reassembly!
			for i := len(rpPayloads) - 1; i >= 0; i-- {
				mtRP := convertMOSubmitRPToMTDeliverRP(t, rpPayloads[i], refs[i])
				sipReq := &ua.Message{
					Method:     "MESSAGE",
					RequestURI: "sip:234100116677935@[2a03:dd00::2]:41001",
					Body:       mtRP,
				}
				sipReq.AddHeader("From", "<sip:smsc.ims.mnc010.mcc234.3gppnetwork.org>;tag=111")
				sipReq.AddHeader("To", "<sip:234100116677935@ims.mnc010.mcc234.3gppnetwork.org>")
				sipReq.AddHeader("Call-ID", "mt-cid")
				sipReq.AddHeader("CSeq", "1 MESSAGE")
				sipReq.AddHeader("Content-Type", "application/vnd.3gpp.sms")

				eng.HandleInboundSIPMessage(context.Background(), line, nil, sipReq, func(_ *ua.Message) error { return nil })
			}

			mu.Lock()
			defer mu.Unlock()
			if len(delivered) != 1 {
				t.Fatalf("expected exactly 1 reassembled SMS event, got %d", len(delivered))
			}
			if delivered[0].Body != tc.text {
				t.Fatalf("reassembled text mismatch:\ngot:  %q\nwant: %q", delivered[0].Body, tc.text)
			}
			if delivered[0].Peer != "+447700900123" {
				t.Fatalf("sender mismatch: got %q, want +447700900123", delivered[0].Peer)
			}
		})
	}
}

// TestAMRAndPCMUCodecBridge verifies libopencore-amrnb transcoding in both bandwidth-efficient and octet-aligned modes.
func TestAMRAndPCMUCodecBridge(t *testing.T) {
	for _, oa := range []bool{false, true} {
		codec := media.NewAMRCodec(oa)
		ulawIn := bytes.Repeat([]byte{0xFF}, 160) // 20ms silence in G.711 mu-law
		amrPkt, err := codec.PCMUToAMRPayload(ulawIn)
		if err != nil || len(amrPkt) < 10 {
			t.Fatalf("PCMUToAMRPayload(oa=%v) failed: %v", oa, err)
		}
		ulawOut, err := codec.AMRPayloadToPCMU(amrPkt)
		if err != nil || len(ulawOut) != 160 {
			t.Fatalf("AMRPayloadToPCMU(oa=%v) failed: %v (len=%d)", oa, err, len(ulawOut))
		}
		codec.Close()
	}
}

func convertMOSubmitRPToMTDeliverRP(t *testing.T, moRP []byte, ref byte) []byte {
	// Parse MO RP-DATA: [0]=0x00, [1]=ref, [2]=0x00(OA), [3]=daLen, [4..4+daLen]=SMSC, [4+daLen]=udLen, [5+daLen..]=SUBMIT TPDU
	daLen := int(moRP[3])
	submitTPDU := moRP[5+daLen:]

	// SUBMIT TPDU: [0]=FirstOctet(0x01|UDHI), [1]=TP-MR, [2]=DA_digits, [3]=DA_TON, [4..4+daB]=DA_BCD, [4+daB]=PID, [5+daB]=DCS, [6+daB]=UDL, [7+daB..]=UD
	first := (submitTPDU[0] & 0x40) | 0x04 // SMS-DELIVER (MTI=0, MMS=1) + preserve TP-UDHI
	daDigits := int(submitTPDU[2])
	daBytes := (daDigits + 1) / 2
	addrField := submitTPDU[2 : 4+daBytes]
	pid := submitTPDU[4+daBytes]
	dcs := submitTPDU[5+daBytes]
	udlAndUD := submitTPDU[6+daBytes:]

	scts := []byte{0x62, 0x21, 0x02, 0x32, 0x04, 0x00, 0x00} // 2026-12-20 23:40:00 UTC

	var deliverTPDU bytes.Buffer
	deliverTPDU.WriteByte(first)
	deliverTPDU.Write(addrField)
	deliverTPDU.WriteByte(pid)
	deliverTPDU.WriteByte(dcs)
	deliverTPDU.Write(scts)
	deliverTPDU.Write(udlAndUD)

	smscOA := moRP[4 : 4+daLen]
	var mtRP bytes.Buffer
	mtRP.WriteByte(tpdu.RPMTIDataMT)
	mtRP.WriteByte(ref)
	mtRP.WriteByte(byte(len(smscOA)))
	mtRP.Write(smscOA)
	mtRP.WriteByte(0x00) // MT RP-DA empty
	mtRP.WriteByte(byte(deliverTPDU.Len()))
	mtRP.Write(deliverTPDU.Bytes())
	return mtRP.Bytes()
}
