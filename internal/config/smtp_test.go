package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSMTPDefaultsLegacyAndValidators(t *testing.T) {
	cfgMgr, err := LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	sm := cfgMgr.Snapshot().Notifications.SMTP
	if sm.Port != DefaultSMTPPort || sm.Encryption != SMTPEncryptionStartTLS {
		t.Fatalf("unexpected SMTP defaults: port=%d enc=%q", sm.Port, sm.Encryption)
	}
	if !sm.IncomingSMS || !sm.IncomingCall || !sm.DisconnectAlert || sm.AlertRepeatIntervalSec != DefaultTelegramAlertRepeatSec {
		t.Fatalf("unexpected SMTP toggle defaults: %+v", sm)
	}
	if sm.Proxy.IPFamily != "prefer_ipv4" || sm.Proxy.Enabled {
		t.Fatalf("unexpected SMTP proxy defaults: %+v", sm.Proxy)
	}

	// Legacy YAML missing smtp block inherits defaults.
	legacyPath := filepath.Join(t.TempDir(), "legacy.yaml")
	if err := os.WriteFile(legacyPath, []byte("notifications:\n  telegram:\n    enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyMgr, err := LoadOrInit(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	lsm := legacyMgr.Snapshot().Notifications.SMTP
	if lsm.Port != DefaultSMTPPort || lsm.Encryption != SMTPEncryptionStartTLS || !lsm.DisconnectAlert || lsm.AlertRepeatIntervalSec != DefaultTelegramAlertRepeatSec {
		t.Fatalf("legacy config did not inherit SMTP defaults: %+v", lsm)
	}

	for raw, want := range map[string]string{
		"":             SMTPEncryptionStartTLS,
		"starttls":     SMTPEncryptionStartTLS,
		"STARTTLS":     SMTPEncryptionStartTLS,
		"tls":          SMTPEncryptionTLS,
		"ssl":          SMTPEncryptionTLS,
		"smtps":        SMTPEncryptionTLS,
		"implicit_tls": SMTPEncryptionTLS,
		"none":         SMTPEncryptionNone,
		"plain":        SMTPEncryptionNone,
		"unknown":      SMTPEncryptionStartTLS,
	} {
		if got := NormalizeSMTPEncryption(raw); got != want {
			t.Errorf("NormalizeSMTPEncryption(%q) = %q, want %q", raw, got, want)
		}
	}
	if IsSupportedSMTPEncryption("bogus") {
		t.Error("expected IsSupportedSMTPEncryption(bogus) == false")
	}

	for _, valid := range []string{"", "smtp.example.com", "127.0.0.1", "::1", "[2001:db8::1]"} {
		if err := ValidateSMTPHost(valid); err != nil {
			t.Errorf("ValidateSMTPHost(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{
		"smtp.example.com:587",
		"smtp://example.com",
		"user@smtp.example.com",
		"smtp example.com",
		"[::1",
		"[]",
	} {
		if err := ValidateSMTPHost(invalid); err == nil {
			t.Errorf("ValidateSMTPHost(%q) = nil, want error", invalid)
		}
	}

	addr, err := ParseSMTPFrom("VoWiFiGW <noreply@example.com>", "ignored")
	if err != nil || addr.Name != "VoWiFiGW" || addr.Address != "noreply@example.com" {
		t.Fatalf("ParseSMTPFrom display name = (%v, %v)", addr, err)
	}
	addr, err = ParseSMTPFrom("", "sender@example.com")
	if err != nil || addr.Address != "sender@example.com" {
		t.Fatalf("ParseSMTPFrom username fallback = (%v, %v)", addr, err)
	}
	for _, bad := range []string{"", "not-an-email", "a@b.com\r\nBcc: x@y.com", "a@b c@d.com"} {
		if _, err := ParseSMTPFrom(bad, ""); err == nil {
			t.Errorf("ParseSMTPFrom(%q) = nil, want error", bad)
		}
	}

	list, err := ParseSMTPRecipients(`Alice <a@example.com>; B@EXAMPLE.COM, "Bob;Jr" <bob@example.com>, a@example.com`)
	if err != nil {
		t.Fatalf("ParseSMTPRecipients error: %v", err)
	}
	if len(list) != 3 || list[0].Address != "a@example.com" || list[1].Address != "B@EXAMPLE.COM" || list[2].Address != "bob@example.com" {
		t.Fatalf("ParseSMTPRecipients unexpected list: %+v", list)
	}
	for _, bad := range []string{"bad-email", "a@example.com\r\nCc: x@y.com", "a@"} {
		if _, err := ParseSMTPRecipients(bad); err == nil {
			t.Errorf("ParseSMTPRecipients(%q) = nil, want error", bad)
		}
	}
}

func TestResolveLineSMTPTargetsAndPersistence(t *testing.T) {
	global := SMTPConfig{
		Enabled:    true,
		Host:       "smtp.example.com",
		Port:       587,
		Encryption: SMTPEncryptionStartTLS,
		Username:   "noreply@example.com",
		Password:   "smtp-secret",
		From:       "VoWiFiGW <noreply@example.com>",
		To:         "global@example.com, shared@example.com",
		Proxy:      SOCKS5Config{Enabled: true, Address: "127.0.0.1:1080"},
	}

	// Disabled global suppresses all targets.
	disabled := global
	disabled.Enabled = false
	if got := ResolveLineSMTPTargets(disabled, LineSMTPConfig{To: "line@example.com"}, NotifyTargetCustom); len(got) != 0 {
		t.Fatalf("disabled global emitted targets: %+v", got)
	}

	// Global mode uses global To and ignores line To.
	got := ResolveLineSMTPTargets(global, LineSMTPConfig{To: "line@example.com"}, NotifyTargetGlobal)
	if len(got) != 1 || got[0].To != "<global@example.com>, <shared@example.com>" || !got[0].Proxy.Enabled {
		t.Fatalf("global mode unexpected targets: %+v", got)
	}

	// Custom mode works even when global To is empty.
	emptyToGlobal := global
	emptyToGlobal.To = ""
	got = ResolveLineSMTPTargets(emptyToGlobal, LineSMTPConfig{To: "line@example.com"}, NotifyTargetCustom)
	if len(got) != 1 || got[0].To != "<line@example.com>" {
		t.Fatalf("custom mode with empty global To unexpected targets: %+v", got)
	}

	// Custom mode with empty line To ignores dedicated target (does NOT fall back to global).
	got = ResolveLineSMTPTargets(global, LineSMTPConfig{To: "   "}, NotifyTargetCustom)
	if len(got) != 0 {
		t.Fatalf("custom mode with empty line To should return nil, got %+v", got)
	}

	// Both mode splits targets (privacy) and deduplicates shared address case-insensitively.
	got = ResolveLineSMTPTargets(global, LineSMTPConfig{To: "SHARED@example.com, line@example.com"}, NotifyTargetBoth)
	if len(got) != 2 {
		t.Fatalf("both mode expected 2 separate targets, got %d: %+v", len(got), got)
	}
	if got[0].To != "<global@example.com>, <shared@example.com>" || got[1].To != "<line@example.com>" {
		t.Fatalf("both mode unexpected split/dedup targets: %+v", got)
	}

	// Both mode where all custom recipients duplicate global returns only global target.
	got = ResolveLineSMTPTargets(global, LineSMTPConfig{To: "Global@Example.com"}, NotifyTargetBoth)
	if len(got) != 1 || got[0].To != "<global@example.com>, <shared@example.com>" {
		t.Fatalf("both mode failed to drop duplicate custom target: %+v", got)
	}

	// Off mode returns nil.
	if got := ResolveLineSMTPTargets(global, LineSMTPConfig{To: "line@example.com"}, NotifyTargetOff); len(got) != 0 {
		t.Fatalf("off mode unexpected targets: %+v", got)
	}

	// Persistence & invalid recipient rejection in UpsertLine.
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cfgMgr.UpsertLine(LineConfig{
		ID:          "1",
		Name:        "Bad SMTP",
		ICCID:       "8944100000000000001",
		IMSI:        "234101000000001",
		SIPAccounts: []SIPAccount{{Username: "sim1", Password: "pw1"}},
		Notifications: LineNotificationsConfig{
			SMTP: LineSMTPConfig{PushMode: "custom", To: "not-an-email"},
		},
	}); !errors.Is(err, ErrInvalidSMTPRecipient) {
		t.Fatalf("expected ErrInvalidSMTPRecipient, got %v", err)
	}

	saved, err := cfgMgr.UpsertLine(LineConfig{
		ID:          "1",
		Name:        "Good SMTP",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101000000001",
		SIPAccounts: []SIPAccount{{Username: "sim1", Password: "pw1"}},
		Notifications: LineNotificationsConfig{
			SMTP: LineSMTPConfig{PushMode: "both", AlertMode: "custom", To: "  line@example.com  "},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if saved.Notifications.SMTP.PushMode != NotifyTargetBoth ||
		saved.Notifications.SMTP.AlertMode != NotifyTargetCustom ||
		saved.Notifications.SMTP.To != "line@example.com" {
		t.Fatalf("unexpected saved line SMTP config: %+v", saved.Notifications.SMTP)
	}

	reloaded, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	l1, ok := reloaded.GetLine("1")
	if !ok || l1.Notifications.SMTP != saved.Notifications.SMTP {
		t.Fatalf("unexpected reloaded line SMTP config: %+v (ok=%v)", l1.Notifications.SMTP, ok)
	}

	sm := reloaded.Snapshot().Notifications.SMTP
	if sm.AlertNoiseMode != AlertNoiseModeOff || sm.AlertNoiseGraceSec != DefaultAlertNoiseGraceSec {
		t.Fatalf("unexpected SMTP alert noise defaults: mode=%q grace=%d", sm.AlertNoiseMode, sm.AlertNoiseGraceSec)
	}
	sm.AlertNoiseMode = "invalid"
	sm.AlertNoiseGraceSec = -10
	normalizeSMTPConfig(&sm)
	if sm.AlertNoiseMode != AlertNoiseModeOff || sm.AlertNoiseGraceSec != DefaultAlertNoiseGraceSec {
		t.Fatalf("unexpected normalized SMTP noise config: mode=%q grace=%d", sm.AlertNoiseMode, sm.AlertNoiseGraceSec)
	}
	sm.AlertNoiseGraceSec = 0
	normalizeSMTPConfig(&sm)
	if sm.AlertNoiseGraceSec != DefaultAlertNoiseGraceSec {
		t.Fatalf("zero SMTP noise grace normalized to %d, want %d", sm.AlertNoiseGraceSec, DefaultAlertNoiseGraceSec)
	}
	sm.AlertNoiseGraceSec = 1
	normalizeSMTPConfig(&sm)
	if sm.AlertNoiseGraceSec != 1 {
		t.Fatalf("1s SMTP noise grace normalized to %d, want 1", sm.AlertNoiseGraceSec)
	}
}
