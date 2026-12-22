package ua

import "testing"

func TestBuildPRACKRequest(t *testing.T) {
	inv := &Message{
		Method:     "INVITE",
		RequestURI: "sip:+448000188354@ims.example",
	}
	inv.SetHeader("From", `<sip:+447700900123@example>;tag=local-tag`)
	inv.SetHeader("To", `<sip:+448000188354@ims.example>`)
	inv.SetHeader("Call-ID", "call-1@example")
	inv.SetHeader("CSeq", "7 INVITE")

	prov := &Message{
		IsResponse: true,
		StatusCode: 183,
		Reason:     "Session Progress",
	}
	prov.SetHeader("To", `<sip:+448000188354@ims.example>;tag=remote-tag`)
	prov.SetHeader("RSeq", "1")
	prov.SetHeader("Contact", `<sip:tas@ims.example:5060;transport=udp>`)
	prov.SetHeader("Require", "100rel")

	prack, err := buildPRACKRequest(inv, prov, 7, 8)
	if err != nil {
		t.Fatalf("buildPRACKRequest: %v", err)
	}
	if prack.Method != "PRACK" {
		t.Fatalf("method = %q, want PRACK", prack.Method)
	}
	if prack.RequestURI != "sip:tas@ims.example:5060;transport=udp" {
		t.Fatalf("RequestURI = %q", prack.RequestURI)
	}
	if got, want := prack.Header("From"), `<sip:+447700900123@example>;tag=local-tag`; got != want {
		t.Fatalf("From = %q, want %q", got, want)
	}
	if got, want := prack.Header("To"), `<sip:+448000188354@ims.example>;tag=remote-tag`; got != want {
		t.Fatalf("To = %q, want %q", got, want)
	}
	if got, want := prack.Header("Call-ID"), "call-1@example"; got != want {
		t.Fatalf("Call-ID = %q, want %q", got, want)
	}
	if got, want := prack.Header("CSeq"), "8 PRACK"; got != want {
		t.Fatalf("CSeq = %q, want %q", got, want)
	}
	if got, want := prack.Header("RAck"), "1 7 INVITE"; got != want {
		t.Fatalf("RAck = %q, want %q", got, want)
	}
}

func TestBuildPRACKRequestFallsBackToInviteTarget(t *testing.T) {
	inv := &Message{Method: "INVITE", RequestURI: "sip:+448000188354@ims.example"}
	inv.SetHeader("From", `<sip:+447700900123@example>;tag=t`)
	inv.SetHeader("To", `<sip:+448000188354@ims.example>`)
	inv.SetHeader("Call-ID", "call-2@example")
	inv.SetHeader("CSeq", "9 INVITE")
	prov := &Message{IsResponse: true, StatusCode: 180, Reason: "Ringing"}
	prov.SetHeader("To", `<sip:+448000188354@ims.example>;tag=r`)
	prov.SetHeader("RSeq", "2")

	prack, err := buildPRACKRequest(inv, prov, 9, 10)
	if err != nil {
		t.Fatalf("buildPRACKRequest: %v", err)
	}
	if prack.RequestURI != inv.RequestURI {
		t.Fatalf("RequestURI = %q, want %q", prack.RequestURI, inv.RequestURI)
	}
	if got, want := prack.Header("RAck"), "2 9 INVITE"; got != want {
		t.Fatalf("RAck = %q, want %q", got, want)
	}
}

func TestBuildPRACKRequestRejectsMissingRSeq(t *testing.T) {
	inv := &Message{Method: "INVITE", RequestURI: "sip:x@example"}
	prov := &Message{IsResponse: true, StatusCode: 183, Reason: "Session Progress"}
	if _, err := buildPRACKRequest(inv, prov, 1, 2); err == nil {
		t.Fatal("expected error for provisional without RSeq")
	}
}
