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
