package ikev2

import "testing"

func TestMatchIDPayload(t *testing.T) {
	expected := BuildIDPayload(PayloadIDr, ID_FQDN, []byte("ims"))
	for _, tc := range []struct {
		name string
		body []byte
		want bool
	}{
		{name: "exact", body: BuildIDPayload(PayloadIDr, ID_FQDN, []byte("ims")).Body, want: true},
		{name: "case insensitive with root dot", body: BuildIDPayload(PayloadIDr, ID_FQDN, []byte("IMS.")).Body, want: true},
		{name: "wrong APN", body: BuildIDPayload(PayloadIDr, ID_FQDN, []byte("internet")).Body, want: false},
		{name: "wrong type", body: BuildIDPayload(PayloadIDr, ID_RFC822_ADDR, []byte("ims")).Body, want: false},
		{name: "truncated", body: []byte{ID_FQDN}, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := MatchIDPayload(tc.body, expected.Body); got != tc.want {
				t.Fatalf("MatchIDPayload = %v, want %v", got, tc.want)
			}
		})
	}
}
