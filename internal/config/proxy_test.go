package config

import (
	"path/filepath"
	"testing"
)

func TestNormalizeSOCKS5(t *testing.T) {
	s := SOCKS5Config{
		Address:   "  socks5h://alice:s3cret@[2001:db8::1]:1080  ",
		RemoteDNS: "2001:4860:4860::8888",
		IPFamily:  "INVALID",
	}
	NormalizeSOCKS5(&s)
	if s.Address != "[2001:db8::1]:1080" {
		t.Fatalf("Address = %q, want [2001:db8::1]:1080", s.Address)
	}
	if s.Username != "alice" || s.Password != "s3cret" || !s.HasPassword {
		t.Fatalf("unexpected credentials: user=%q pass=%q has=%v", s.Username, s.Password, s.HasPassword)
	}
	if s.RemoteDNS != "[2001:4860:4860::8888]:53" {
		t.Fatalf("RemoteDNS = %q, want [2001:4860:4860::8888]:53", s.RemoteDNS)
	}
	if s.IPFamily != "prefer_ipv4" {
		t.Fatalf("IPFamily = %q, want prefer_ipv4", s.IPFamily)
	}

	// ClearPassword must prevent extracting password from URL.
	s2 := SOCKS5Config{
		Address:       "socks5://bob:pw@127.0.0.1:1080",
		ClearPassword: true,
		IPFamily:      "IPV6_ONLY",
	}
	NormalizeSOCKS5(&s2)
	if s2.Password != "" || s2.HasPassword {
		t.Fatalf("expected password cleared, got %q / %v", s2.Password, s2.HasPassword)
	}
	if s2.IPFamily != "ipv6_only" {
		t.Fatalf("IPFamily = %q, want ipv6_only", s2.IPFamily)
	}
}

func TestResolveLineSOCKS5ThreeStateAndFailClosed(t *testing.T) {
	globalOff := Default().EPDG
	globalOn := Default().EPDG
	globalOn.SOCKS5 = SOCKS5Config{
		Enabled:  true,
		Address:  "127.0.0.1:1080",
		Username: "guser",
		Password: "gpass",
		IPFamily: "prefer_ipv6",
	}
	globalBad := Default().EPDG
	globalBad.SOCKS5 = SOCKS5Config{Enabled: true, Address: "bad-addr-without-port"}

	// inherit with global off -> direct
	if cfg, err := ResolveLineSOCKS5(globalOff, LineConfig{ProxyMode: "inherit"}); err != nil || cfg != nil {
		t.Fatalf("inherit+off got (%v, %v), want (nil, nil)", cfg, err)
	}

	// inherit with global on -> global cfg
	cfg, err := ResolveLineSOCKS5(globalOn, LineConfig{ProxyMode: ""})
	if err != nil || cfg == nil || cfg.Address != "127.0.0.1:1080" || cfg.IPFamily != "prefer_ipv6" {
		t.Fatalf("inherit+on got (%+v, %v)", cfg, err)
	}

	// direct overrides global on
	if cfg, err := ResolveLineSOCKS5(globalOn, LineConfig{ProxyMode: "direct"}); err != nil || cfg != nil {
		t.Fatalf("direct+on got (%v, %v), want (nil, nil)", cfg, err)
	}

	// custom overrides global on (and even global off)
	customLine := LineConfig{
		ProxyMode: "custom",
		SOCKS5: SOCKS5Config{
			Address: "socks5://[2001:db8::2]:1088",
		},
	}
	cfg, err = ResolveLineSOCKS5(globalOn, customLine)
	if err != nil || cfg == nil || !cfg.Enabled || cfg.Address != "[2001:db8::2]:1088" {
		t.Fatalf("custom got (%+v, %v)", cfg, err)
	}

	// Fail-closed on invalid global or custom proxy address
	if _, err := ResolveLineSOCKS5(globalBad, LineConfig{ProxyMode: "inherit"}); err == nil {
		t.Fatal("expected error for invalid global SOCKS5 address")
	}
	if _, err := ResolveLineSOCKS5(globalOff, LineConfig{ProxyMode: "custom", SOCKS5: SOCKS5Config{Address: ""}}); err == nil {
		t.Fatal("expected error for empty custom SOCKS5 address")
	}
}

func TestUpsertLineSOCKS5PasswordPreserveAndClear(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	mgr, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	created, err := mgr.UpsertLine(LineConfig{
		ID:        "1",
		Name:      "SIM-1",
		ICCID:     "8930222000000000001",
		IMSI:      "302220123456789",
		ProxyMode: "custom",
		SOCKS5: SOCKS5Config{
			Address:  "127.0.0.1:1080",
			Username: "u1",
			Password: "secret",
		},
	})
	if err != nil {
		t.Fatalf("UpsertLine create: %v", err)
	}
	if !created.SOCKS5.HasPassword {
		t.Fatal("expected HasPassword=true on create")
	}

	// Updating with same username and empty password preserves saved password.
	updated, err := mgr.UpsertLine(LineConfig{
		ID:        "1",
		Name:      "SIM-1-renamed",
		ICCID:     "8930222000000000001",
		IMSI:      "302220123456789",
		ProxyMode: "custom",
		SOCKS5: SOCKS5Config{
			Address:  "127.0.0.1:1080",
			Username: "u1",
			Password: "",
		},
	})
	if err != nil {
		t.Fatalf("UpsertLine preserve: %v", err)
	}
	if !updated.SOCKS5.HasPassword || updated.SOCKS5.Password != "secret" {
		t.Fatalf("expected preserved password, got %+v", updated.SOCKS5)
	}

	// Explicit ClearPassword removes saved password.
	cleared, err := mgr.UpsertLine(LineConfig{
		ID:        "1",
		Name:      "SIM-1-renamed",
		ICCID:     "8930222000000000001",
		IMSI:      "302220123456789",
		ProxyMode: "custom",
		SOCKS5: SOCKS5Config{
			Address:       "127.0.0.1:1080",
			Username:      "u1",
			ClearPassword: true,
		},
	})
	if err != nil {
		t.Fatalf("UpsertLine clear: %v", err)
	}
	if cleared.SOCKS5.HasPassword || cleared.SOCKS5.Password != "" {
		t.Fatalf("expected cleared password, got %+v", cleared.SOCKS5)
	}

	// Re-save password then clear username -> also clears password.
	if _, err := mgr.UpsertLine(LineConfig{
		ID:        "1",
		Name:      "SIM-1",
		ICCID:     "8930222000000000001",
		IMSI:      "302220123456789",
		ProxyMode: "custom",
		SOCKS5: SOCKS5Config{
			Address:  "127.0.0.1:1080",
			Username: "u1",
			Password: "secret2",
		},
	}); err != nil {
		t.Fatal(err)
	}
	noUser, err := mgr.UpsertLine(LineConfig{
		ID:        "1",
		Name:      "SIM-1",
		ICCID:     "8930222000000000001",
		IMSI:      "302220123456789",
		ProxyMode: "custom",
		SOCKS5: SOCKS5Config{
			Address:  "127.0.0.1:1080",
			Username: "",
			Password: "",
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if noUser.SOCKS5.HasPassword || noUser.SOCKS5.Password != "" {
		t.Fatalf("expected password cleared when username emptied, got %+v", noUser.SOCKS5)
	}
}
