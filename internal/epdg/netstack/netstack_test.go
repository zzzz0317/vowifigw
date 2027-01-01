package netstack_test

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/epdg/netstack"
)

func TestVirtualNICClosedFailsFast(t *testing.T) {
	vnic, err := netstack.New(netstack.Config{
		MTU:  1400,
		IPv6: netip.MustParseAddr("fd00:1234::2"),
	})
	if err != nil {
		t.Fatalf("netstack.New: %v", err)
	}
	if err := vnic.Close(); err != nil {
		t.Fatalf("vnic.Close: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	start := time.Now()
	if _, err := vnic.DialTCP(ctx, 0, netip.MustParseAddrPort("[fd00:1234::1]:5060")); !errors.Is(err, netstack.ErrClosed) {
		t.Fatalf("DialTCP err = %v, want ErrClosed", err)
	}
	if _, err := vnic.ListenTCP(41001, true); !errors.Is(err, netstack.ErrClosed) {
		t.Fatalf("ListenTCP err = %v, want ErrClosed", err)
	}
	if _, err := vnic.DialUDP(0, netip.MustParseAddrPort("[fd00:1234::1]:5060")); !errors.Is(err, netstack.ErrClosed) {
		t.Fatalf("DialUDP err = %v, want ErrClosed", err)
	}
	if _, err := vnic.ListenUDP(41002, true); !errors.Is(err, netstack.ErrClosed) {
		t.Fatalf("ListenUDP err = %v, want ErrClosed", err)
	}
	if elapsed := time.Since(start); elapsed >= 200*time.Millisecond {
		t.Fatalf("closed VirtualNIC operations took %v, want < 200ms", elapsed)
	}
}
