package sipserver

import (
	"testing"

	"github.com/zzzz0317/vowifigw/internal/ims/ua"
)

func TestIMSCaptureProvisionalSDP(t *testing.T) {
	var early []byte
	capture := captureIMSProvisionalSDP(&early)

	msg := &ua.Message{IsResponse: true, StatusCode: 183, Reason: "Session Progress"}
	msg.SetHeader("Content-Type", "application/sdp")
	msg.Body = []byte("v=0\r\n")
	capture(msg)
	if string(early) != "v=0\r\n" {
		t.Fatalf("early SDP = %q", early)
	}

	// A later provisional without SDP must not erase the retained answer.
	capture(&ua.Message{IsResponse: true, StatusCode: 180, Reason: "Ringing"})
	if string(early) != "v=0\r\n" {
		t.Fatalf("early SDP was erased: %q", early)
	}

	// Non-SDP bodies are ignored.
	other := &ua.Message{IsResponse: true, StatusCode: 183, Reason: "Session Progress"}
	other.SetHeader("Content-Type", "text/plain")
	other.Body = []byte("not sdp")
	capture(other)
	if string(early) != "v=0\r\n" {
		t.Fatalf("non-SDP body replaced early SDP: %q", early)
	}
}

func TestIMSAnswerSDPPrefersFinal(t *testing.T) {
	final := &ua.Message{IsResponse: true, StatusCode: 200, Reason: "OK"}
	final.SetHeader("Content-Type", "application/sdp")
	final.Body = []byte("final-sdp")
	if got := imsAnswerSDP(final, []byte("early-sdp")); string(got) != "final-sdp" {
		t.Fatalf("imsAnswerSDP = %q, want final-sdp", got)
	}

	emptyFinal := &ua.Message{IsResponse: true, StatusCode: 200, Reason: "OK"}
	if got := imsAnswerSDP(emptyFinal, []byte("early-sdp")); string(got) != "early-sdp" {
		t.Fatalf("imsAnswerSDP fallback = %q, want early-sdp", got)
	}

	// A final response with a non-SDP body must not hide the early SDP answer.
	nonSDPFinal := &ua.Message{IsResponse: true, StatusCode: 200, Reason: "OK"}
	nonSDPFinal.SetHeader("Content-Type", "text/plain")
	nonSDPFinal.Body = []byte("not an sdp")
	if got := imsAnswerSDP(nonSDPFinal, []byte("early-sdp")); string(got) != "early-sdp" {
		t.Fatalf("imsAnswerSDP non-SDP final = %q, want early-sdp", got)
	}

	// A final response whose SDP lacks Content-Type is still usable when the
	// body starts with the SDP version line.
	untypedFinal := &ua.Message{IsResponse: true, StatusCode: 200, Reason: "OK"}
	untypedFinal.Body = []byte("v=0\r\n")
	if got := imsAnswerSDP(untypedFinal, []byte("early-sdp")); string(got) != "v=0\r\n" {
		t.Fatalf("imsAnswerSDP untyped final = %q, want final SDP", got)
	}
}
