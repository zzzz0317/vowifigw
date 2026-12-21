package ua

import (
	"strings"
	"testing"
)

func TestMessageSummaryAndDebugString(t *testing.T) {
	inv := &Message{
		Method:     "INVITE",
		RequestURI: "sip:+447700900123@ims.mnc010.mcc234.3gppnetwork.org",
		Body:       []byte("v=0\r\no=- 1 1 IN IP6 2a03::1\r\nm=audio 35000 RTP/AVP 96\r\n"),
	}
	inv.AddHeader("Call-ID", "abc@example")
	inv.AddHeader("CSeq", "1 INVITE")
	inv.AddHeader("Content-Type", "application/sdp")

	if got := inv.Summary(); got != "INVITE sip:+447700900123@ims.mnc010.mcc234.3gppnetwork.org" {
		t.Fatalf("unexpected request summary: %q", got)
	}
	dbg := inv.DebugString()
	for _, want := range []string{
		"INVITE sip:+447700900123@ims.mnc010.mcc234.3gppnetwork.org SIP/2.0\n",
		"Call-ID: abc@example\n",
		"Content-Length: ",
		"\n\nv=0\no=- 1 1 IN IP6 2a03::1\nm=audio 35000 RTP/AVP 96",
	} {
		if !strings.Contains(dbg, want) {
			t.Fatalf("DebugString missing %q in:\n%s", want, dbg)
		}
	}

	resp := &Message{
		IsResponse: true,
		StatusCode: 200,
		Reason:     "OK",
	}
	if got := resp.Summary(); got != "SIP/2.0 200 OK" {
		t.Fatalf("unexpected response summary: %q", got)
	}

	sms := &Message{
		Method:     "MESSAGE",
		RequestURI: "sip:smsc@ims.example",
		Body:       []byte{0x00, 0x01, 0x02, 0xFF, 0xFE},
	}
	sms.AddHeader("Content-Type", "application/vnd.3gpp.sms")
	smsDbg := sms.DebugString()
	if !strings.Contains(smsDbg, "<binary body 5 bytes: 000102FFFE>") {
		t.Fatalf("expected binary body preview, got:\n%s", smsDbg)
	}
}

func TestExtractRegistrationExpires(t *testing.T) {
	resp := &Message{IsResponse: true, StatusCode: 200, Reason: "OK"}
	resp.AddHeader("Expires", "3600")
	resp.AddHeader("Contact", `<sip:other@host:5060>;expires=120, <sip:234100116677935@[2a03::1]:41001;transport=tcp>;+g.3gpp.icsi-ref="urn%3Aurn-7,test";expires=600`)

	hdrExp, contactExp := ExtractRegistrationExpires(resp, "234100116677935")
	if hdrExp != 3600 || contactExp != 600 {
		t.Fatalf("expected hdr=3600 contact=600, got hdr=%d contact=%d", hdrExp, contactExp)
	}

	// Fallback to first Contact with expires= when user doesn't match
	hdrExp2, contactExp2 := ExtractRegistrationExpires(resp, "nonexistent")
	if hdrExp2 != 3600 || contactExp2 != 120 {
		t.Fatalf("expected fallback hdr=3600 contact=120, got hdr=%d contact=%d", hdrExp2, contactExp2)
	}

	// Missing headers return -1
	empty := &Message{IsResponse: true, StatusCode: 200, Reason: "OK"}
	if h, c := ExtractRegistrationExpires(empty, "u"); h != -1 || c != -1 {
		t.Fatalf("expected -1, -1 for missing expires, got %d, %d", h, c)
	}
}

func TestExtractDialogRouteSetAndParseRetryAfter(t *testing.T) {
	msg := &Message{IsResponse: true, StatusCode: 200, Reason: "OK"}
	r1 := "<sip:hop1@[2a03:dd00:1f81:810::4]:6060;lr;p=a,b>"
	r2 := "<sip:hop2@scscf.ims.example:6060;lr>"
	msg.AddHeader("Record-Route", r1+", "+r2)

	fwd := ExtractDialogRouteSet(msg, false)
	if len(fwd) != 2 || fwd[0] != r1 || fwd[1] != r2 {
		t.Fatalf("unexpected forward route set: %#v", fwd)
	}

	rev := ExtractDialogRouteSet(msg, true)
	if len(rev) != 2 || rev[0] != r2 || rev[1] != r1 {
		t.Fatalf("unexpected reversed route set: %#v", rev)
	}

	if got := ParseRetryAfter("361"); got != 361 {
		t.Fatalf("expected 361, got %d", got)
	}
	if got := ParseRetryAfter("120 (Overload);duration=60"); got != 120 {
		t.Fatalf("expected 120, got %d", got)
	}
	if got := ParseRetryAfter("invalid"); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
	if got := ParseRetryAfter("-5"); got != 0 {
		t.Fatalf("expected 0, got %d", got)
	}
}
