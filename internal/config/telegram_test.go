package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestTelegramDefaultsAndAPIURLValidation(t *testing.T) {
	cfgMgr, err := LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	tg := cfgMgr.Snapshot().Notifications.Telegram
	if tg.APIURL != DefaultTelegramAPIURL {
		t.Fatalf("default Telegram API URL = %q, want %q", tg.APIURL, DefaultTelegramAPIURL)
	}
	if tg.Proxy.IPFamily != "prefer_ipv4" || tg.Proxy.Enabled {
		t.Fatalf("unexpected default Telegram proxy: %+v", tg.Proxy)
	}
	if !tg.DisconnectAlert || tg.AlertRepeatIntervalSec != DefaultTelegramAlertRepeatSec {
		t.Fatalf("unexpected default Telegram alert settings: disconnect_alert=%v repeat=%d", tg.DisconnectAlert, tg.AlertRepeatIntervalSec)
	}

	// Legacy YAML missing the new alert fields must inherit defaults.
	legacyPath := filepath.Join(t.TempDir(), "legacy.yaml")
	legacyYAML := []byte("notifications:\n  telegram:\n    enabled: true\n    bot_token: tok\n    chat_id: \"123\"\n")
	if err := os.WriteFile(legacyPath, legacyYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyMgr, err := LoadOrInit(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	legacyTG := legacyMgr.Snapshot().Notifications.Telegram
	if !legacyTG.DisconnectAlert || legacyTG.AlertRepeatIntervalSec != DefaultTelegramAlertRepeatSec {
		t.Fatalf("legacy config did not inherit alert defaults: disconnect_alert=%v repeat=%d", legacyTG.DisconnectAlert, legacyTG.AlertRepeatIntervalSec)
	}

	for _, valid := range []string{
		"",
		"https://api.telegram.org",
		"https://telegram.example.com/base/",
		"http://127.0.0.1:8081",
	} {
		if err := ValidateTelegramAPIURL(valid); err != nil {
			t.Errorf("ValidateTelegramAPIURL(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{
		"ftp://api.telegram.org",
		"api.telegram.org",
		"https://user:pass@api.telegram.org",
		"https://api.telegram.org/?x=1",
		"https://api.telegram.org/#frag",
	} {
		if err := ValidateTelegramAPIURL(invalid); err == nil {
			t.Errorf("ValidateTelegramAPIURL(%q) = nil, want error", invalid)
		}
	}

	tg.APIURL = "https://telegram.example.com/base/"
	tg.AlertRepeatIntervalSec = -10
	normalizeTelegramConfig(&tg)
	if tg.APIURL != "https://telegram.example.com/base" {
		t.Fatalf("normalized Telegram API URL = %q", tg.APIURL)
	}
	if tg.AlertRepeatIntervalSec != DefaultTelegramAlertRepeatSec {
		t.Fatalf("negative alert repeat interval normalized to %d, want %d", tg.AlertRepeatIntervalSec, DefaultTelegramAlertRepeatSec)
	}
}

func TestNormalizeNotifyTargetModeAndResolveLineTelegramTargets(t *testing.T) {
	for raw, want := range map[string]string{
		"":       NotifyTargetGlobal,
		"  ":     NotifyTargetGlobal,
		"bogus":  NotifyTargetGlobal,
		"global": NotifyTargetGlobal,
		"GLOBAL": NotifyTargetGlobal,
		"custom": NotifyTargetCustom,
		"both":   NotifyTargetBoth,
		"off":    NotifyTargetOff,
	} {
		if got := NormalizeNotifyTargetMode(raw); got != want {
			t.Errorf("NormalizeNotifyTargetMode(%q) = %q, want %q", raw, got, want)
		}
	}

	global := TelegramConfig{
		Enabled:  true,
		BotToken: "g-tok",
		ChatID:   "g-chat",
		APIURL:   "https://tg.local",
		Proxy:    SOCKS5Config{Enabled: true, Address: "127.0.0.1:1080"},
	}

	// Disabled global switch suppresses all targets even with line overrides.
	disabled := global
	disabled.Enabled = false
	if got := ResolveLineTelegramTargets(disabled, LineTelegramConfig{BotToken: "l-tok", ChatID: "l-chat"}, NotifyTargetCustom); len(got) != 0 {
		t.Fatalf("disabled global emitted targets: %+v", got)
	}

	// Global mode uses global credentials and ignores line overrides.
	got := ResolveLineTelegramTargets(global, LineTelegramConfig{BotToken: "l-tok", ChatID: "l-chat"}, NotifyTargetGlobal)
	if len(got) != 1 || got[0].BotToken != "g-tok" || got[0].ChatID != "g-chat" || got[0].APIURL != global.APIURL || !got[0].Proxy.Enabled {
		t.Fatalf("global mode unexpected targets: %+v", got)
	}

	// Custom mode with both line fields set works even if global token/chat are empty.
	emptyGlobal := TelegramConfig{Enabled: true, APIURL: "https://tg.local"}
	got = ResolveLineTelegramTargets(emptyGlobal, LineTelegramConfig{BotToken: "l-tok", ChatID: "l-chat"}, NotifyTargetCustom)
	if len(got) != 1 || got[0].BotToken != "l-tok" || got[0].ChatID != "l-chat" || !got[0].HasToken {
		t.Fatalf("custom mode with empty global unexpected targets: %+v", got)
	}

	// Custom mode with only ChatID falls back to global BotToken.
	got = ResolveLineTelegramTargets(global, LineTelegramConfig{ChatID: "l-chat"}, NotifyTargetCustom)
	if len(got) != 1 || got[0].BotToken != "g-tok" || got[0].ChatID != "l-chat" {
		t.Fatalf("custom mode chat-only fallback unexpected targets: %+v", got)
	}

	// Custom mode with only BotToken falls back to global ChatID.
	got = ResolveLineTelegramTargets(global, LineTelegramConfig{BotToken: "l-tok"}, NotifyTargetCustom)
	if len(got) != 1 || got[0].BotToken != "l-tok" || got[0].ChatID != "g-chat" {
		t.Fatalf("custom mode token-only fallback unexpected targets: %+v", got)
	}

	// Custom mode with neither line field ignores dedicated target (does NOT fall back to global).
	got = ResolveLineTelegramTargets(global, LineTelegramConfig{}, NotifyTargetCustom)
	if len(got) != 0 {
		t.Fatalf("custom mode with empty line fields should return nil, got %+v", got)
	}

	// Both mode with distinct custom target sends to both.
	got = ResolveLineTelegramTargets(global, LineTelegramConfig{BotToken: "l-tok", ChatID: "l-chat"}, NotifyTargetBoth)
	if len(got) != 2 || got[0].ChatID != "g-chat" || got[1].BotToken != "l-tok" || got[1].ChatID != "l-chat" {
		t.Fatalf("both mode unexpected targets: %+v", got)
	}

	// Both mode with neither line field ignores dedicated target and sends only to global.
	got = ResolveLineTelegramTargets(global, LineTelegramConfig{}, NotifyTargetBoth)
	if len(got) != 1 || got[0].BotToken != "g-tok" || got[0].ChatID != "g-chat" {
		t.Fatalf("both mode empty line unexpected targets: %+v", got)
	}

	// Both mode deduplicates identical resolved (BotToken, ChatID).
	got = ResolveLineTelegramTargets(global, LineTelegramConfig{BotToken: "g-tok", ChatID: "g-chat"}, NotifyTargetBoth)
	if len(got) != 1 {
		t.Fatalf("both mode failed to deduplicate identical target: %+v", got)
	}

	// Off mode sends nothing.
	if got := ResolveLineTelegramTargets(global, LineTelegramConfig{BotToken: "l-tok", ChatID: "l-chat"}, NotifyTargetOff); len(got) != 0 {
		t.Fatalf("off mode unexpected targets: %+v", got)
	}
}

func TestLineTelegramPersistencePreserveAndClear(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	saved, err := cfgMgr.UpsertLine(LineConfig{
		ID:          "1",
		Name:        "Line 1",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101000000001",
		SIPAccounts: []SIPAccount{{Username: "sim1", Password: "pw1"}},
		Notifications: LineNotificationsConfig{
			Telegram: LineTelegramConfig{
				PushMode:  "both",
				AlertMode: "custom",
				BotToken:  "line-secret-token",
				ChatID:    "555666",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !saved.Notifications.Telegram.HasToken {
		t.Fatalf("saved line lacks HasToken=true: %+v", saved.Notifications.Telegram)
	}

	// Blank BotToken preserves existing saved token.
	updated, err := cfgMgr.UpsertLine(LineConfig{
		ID:          "1",
		Name:        "Line 1 updated",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101000000001",
		SIPAccounts: []SIPAccount{{Username: "sim1", Password: ""}},
		Notifications: LineNotificationsConfig{
			Telegram: LineTelegramConfig{
				PushMode:  "custom",
				AlertMode: "off",
				BotToken:  "",
				ChatID:    "777888",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if updated.Notifications.Telegram.BotToken != "line-secret-token" || !updated.Notifications.Telegram.HasToken {
		t.Fatalf("blank BotToken did not preserve saved token: %+v", updated.Notifications.Telegram)
	}

	// Reload from YAML verifies disk persistence.
	reloaded, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	l1, ok := reloaded.GetLine("1")
	if !ok {
		t.Fatal("reloaded line 1 missing")
	}
	if l1.Notifications.Telegram.BotToken != "line-secret-token" ||
		!l1.Notifications.Telegram.HasToken ||
		l1.Notifications.Telegram.PushMode != NotifyTargetCustom ||
		l1.Notifications.Telegram.AlertMode != NotifyTargetOff ||
		l1.Notifications.Telegram.ChatID != "777888" {
		t.Fatalf("unexpected reloaded line telegram config: %+v", l1.Notifications.Telegram)
	}

	// ClearToken clears saved token.
	cleared, err := reloaded.UpsertLine(LineConfig{
		ID:          "1",
		Name:        "Line 1 cleared",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101000000001",
		SIPAccounts: []SIPAccount{{Username: "sim1", Password: ""}},
		Notifications: LineNotificationsConfig{
			Telegram: LineTelegramConfig{
				PushMode:   "global",
				AlertMode:  "global",
				ClearToken: true,
				ChatID:     "",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if cleared.Notifications.Telegram.BotToken != "" || cleared.Notifications.Telegram.HasToken {
		t.Fatalf("ClearToken did not clear saved token: %+v", cleared.Notifications.Telegram)
	}
}

func TestTelegramAlertNoiseDefaultsNormalizationAndJSON(t *testing.T) {
	cfgMgr, err := LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	tg := cfgMgr.Snapshot().Notifications.Telegram
	if tg.AlertNoiseMode != AlertNoiseModeOff || tg.AlertNoiseGraceSec != DefaultAlertNoiseGraceSec || tg.AlertNoiseSilent {
		t.Fatalf("unexpected Telegram alert noise defaults: mode=%q grace=%d silent=%v",
			tg.AlertNoiseMode, tg.AlertNoiseGraceSec, tg.AlertNoiseSilent)
	}

	legacyPath := filepath.Join(t.TempDir(), "legacy.yaml")
	legacyYAML := []byte("notifications:\n  telegram:\n    enabled: true\n    bot_token: tok\n    chat_id: \"123\"\n")
	if err := os.WriteFile(legacyPath, legacyYAML, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyMgr, err := LoadOrInit(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	ltg := legacyMgr.Snapshot().Notifications.Telegram
	if ltg.AlertNoiseMode != AlertNoiseModeOff || ltg.AlertNoiseGraceSec != DefaultAlertNoiseGraceSec || ltg.AlertNoiseSilent {
		t.Fatalf("legacy config did not inherit Telegram noise defaults: %+v", ltg)
	}

	for raw, want := range map[string]string{
		"":              AlertNoiseModeOff,
		"off":           AlertNoiseModeOff,
		"SUPPRESS":      AlertNoiseModeSuppress,
		"recovery_only": AlertNoiseModeRecoveryOnly,
		"unknown":       AlertNoiseModeOff,
	} {
		if got := NormalizeAlertNoiseMode(raw); got != want {
			t.Errorf("NormalizeAlertNoiseMode(%q) = %q, want %q", raw, got, want)
		}
	}
	if IsSupportedAlertNoiseMode("bogus") {
		t.Fatal("expected IsSupportedAlertNoiseMode(bogus) == false")
	}

	tg.AlertNoiseMode = "bad"
	tg.AlertNoiseGraceSec = -5
	normalizeTelegramConfig(&tg)
	if tg.AlertNoiseMode != AlertNoiseModeOff || tg.AlertNoiseGraceSec != DefaultAlertNoiseGraceSec {
		t.Fatalf("unexpected normalized Telegram noise config: mode=%q grace=%d", tg.AlertNoiseMode, tg.AlertNoiseGraceSec)
	}
	tg.AlertNoiseGraceSec = 0
	normalizeTelegramConfig(&tg)
	if tg.AlertNoiseGraceSec != DefaultAlertNoiseGraceSec {
		t.Fatalf("zero Telegram noise grace normalized to %d, want %d", tg.AlertNoiseGraceSec, DefaultAlertNoiseGraceSec)
	}
	tg.AlertNoiseGraceSec = 1
	normalizeTelegramConfig(&tg)
	if tg.AlertNoiseGraceSec != 1 {
		t.Fatalf("1s Telegram noise grace normalized to %d, want 1", tg.AlertNoiseGraceSec)
	}
}
