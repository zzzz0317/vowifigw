package epdg

import (
	"net"
	"testing"
)

func TestAllowedIKESource(t *testing.T) {
	tun := &Tunnel{
		remoteAddr: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4500},
		ikePort:    500,
		nattPort:   4500,
	}
	for _, tc := range []struct {
		name string
		addr net.Addr
		want bool
	}{
		{name: "expected nat-t source", addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 4500}, want: true},
		{name: "expected ike source port", addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 500}, want: true},
		{name: "wrong IP", addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.11"), Port: 4500}, want: false},
		{name: "unexpected port", addr: &net.UDPAddr{IP: net.ParseIP("192.0.2.10"), Port: 6000}, want: false},
		{name: "nil source", addr: nil, want: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tun.allowedIKESource(tc.addr); got != tc.want {
				t.Fatalf("allowedIKESource(%v) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}
