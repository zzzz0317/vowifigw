package sipserver

// imsTargetURI builds the Request-URI and To URI for an outbound IMS voice
// call. E.164 numbers must be identified as phone numbers (user=phone) so the
// IMS core routes them as telephone numbers; a bare short code stays a plain
// SIP URI.
func imsTargetURI(dialNum, realm string) string {
	if isE164PhoneNumber(dialNum) {
		return "sip:" + dialNum + "@" + realm + ";user=phone"
	}
	return "sip:" + dialNum + "@" + realm
}

func isE164PhoneNumber(dialNum string) bool {
	if len(dialNum) < 2 || dialNum[0] != '+' {
		return false
	}
	for i := 1; i < len(dialNum); i++ {
		if dialNum[i] < '0' || dialNum[i] > '9' {
			return false
		}
	}
	return true
}
