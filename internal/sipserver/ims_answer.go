package sipserver

import (
	"strings"

	"github.com/zzzz0317/vowifigw/internal/ims/ua"
)

// captureIMSProvisionalSDP returns a callback that retains the latest SDP
// answer carried by a provisional response (normally a reliable 183).
func captureIMSProvisionalSDP(dst *[]byte) func(*ua.Message) {
	return func(msg *ua.Message) {
		if msg == nil || len(msg.Body) == 0 {
			return
		}
		ct := strings.ToLower(msg.Header("Content-Type"))
		body := strings.TrimSpace(string(msg.Body))
		if !strings.Contains(ct, "application/sdp") && !strings.HasPrefix(body, "v=0") {
			return
		}
		*dst = append((*dst)[:0], msg.Body...)
	}
}

// imsAnswerSDP prefers the SDP in the final response and falls back to the
// provisional SDP. Some carriers complete offer/answer in 183 and send a final
// 200 OK with Content-Length: 0.
func imsAnswerSDP(final *ua.Message, early []byte) []byte {
	if final != nil && len(final.Body) > 0 {
		ct := strings.ToLower(final.Header("Content-Type"))
		body := strings.TrimSpace(string(final.Body))
		if strings.Contains(ct, "application/sdp") || strings.HasPrefix(body, "v=0") {
			return final.Body
		}
	}
	return early
}
