package sipserver

import "testing"

func TestIMSTargetURI(t *testing.T) {
	const realm = "ims.mnc010.mcc234.3gppnetwork.org"
	tests := []struct {
		dialNum string
		want    string
	}{
		{"+448000188354", "sip:+448000188354@" + realm + ";user=phone"},
		{"+447754905398", "sip:+447754905398@" + realm + ";user=phone"},
		{"43430", "sip:43430@" + realm},
		{"+44abc", "sip:+44abc@" + realm},
		{"+", "sip:+@" + realm},
	}
	for _, tc := range tests {
		if got := imsTargetURI(tc.dialNum, realm); got != tc.want {
			t.Fatalf("imsTargetURI(%q) = %q, want %q", tc.dialNum, got, tc.want)
		}
	}
}
