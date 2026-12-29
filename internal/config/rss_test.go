package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRSSDefaultsAndTokenValidation(t *testing.T) {
	cfgMgr, err := LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	rss := cfgMgr.Snapshot().Notifications.RSS
	if rss.Enabled || rss.Token != "" || !rss.SMS || !rss.Calls || !rss.Status {
		t.Fatalf("unexpected default RSS config: %+v", rss)
	}

	// Legacy YAML missing notifications.rss must inherit defaults.
	legacyPath := filepath.Join(t.TempDir(), "legacy.yaml")
	if err := os.WriteFile(legacyPath, []byte("notifications:\n  webhook:\n    enabled: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyMgr, err := LoadOrInit(legacyPath)
	if err != nil {
		t.Fatal(err)
	}
	legacyRSS := legacyMgr.Snapshot().Notifications.RSS
	if legacyRSS.Enabled || !legacyRSS.SMS || !legacyRSS.Calls || !legacyRSS.Status {
		t.Fatalf("legacy config did not inherit RSS defaults: %+v", legacyRSS)
	}

	for _, valid := range []string{"", "abc123", "token_with-symbols.99"} {
		if err := ValidateRSSToken(valid); err != nil {
			t.Errorf("ValidateRSSToken(%q) = %v, want nil", valid, err)
		}
	}
	for _, invalid := range []string{"has space", "has\ttab", "has\nnewline", "bad\x7fchar", strings.Repeat("a", 257)} {
		if err := ValidateRSSToken(invalid); err == nil {
			t.Errorf("ValidateRSSToken(%q) = nil, want error", invalid)
		}
	}
}
