package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestComputeIMEICheckDigitAndValidateLuhn(t *testing.T) {
	// 3GPP TS 23.003 Annex B standard test vector: 49015420323751 -> check digit 8
	cd, err := ComputeIMEICheckDigit("49015420323751")
	if err != nil {
		t.Fatalf("ComputeIMEICheckDigit: %v", err)
	}
	if cd != '8' {
		t.Fatalf("got check digit %q, want '8'", cd)
	}
	if !ValidateIMEILuhn("490154203237518") {
		t.Fatal("expected valid 3GPP test vector IMEI to pass Luhn validation")
	}
	if ValidateIMEILuhn("490154203237519") {
		t.Fatal("expected corrupted IMEI check digit to fail Luhn validation")
	}
	if ValidateIMEILuhn("12345") {
		t.Fatal("expected short IMEI to fail Luhn validation")
	}
	if _, err := ComputeIMEICheckDigit("1234567890123"); err == nil {
		t.Fatal("expected error for 13-digit prefix")
	}
	if _, err := ComputeIMEICheckDigit("1234567890123a"); err == nil {
		t.Fatal("expected error for non-digit character")
	}
}

func TestGenerateRandomDeviceProfile(t *testing.T) {
	seenIPhone := false
	seenPixel8 := false

	for i := 0; i < 200; i++ {
		prof := GenerateRandomDeviceProfile()
		if len(prof.IMEI) != 15 {
			t.Fatalf("iteration %d: got IMEI length %d, want 15 (%q)", i, len(prof.IMEI), prof.IMEI)
		}
		if !ValidateIMEILuhn(prof.IMEI) {
			t.Fatalf("iteration %d: generated IMEI %q failed Luhn check", i, prof.IMEI)
		}
		switch {
		case strings.HasPrefix(prof.IMEI, TACAppleIPhone):
			seenIPhone = true
			if prof.TAC != TACAppleIPhone || prof.UserAgent != UAAppleIPhone {
				t.Fatalf("mismatched iPhone profile: %+v", prof)
			}
		case strings.HasPrefix(prof.IMEI, TACGooglePixel8):
			seenPixel8 = true
			if prof.TAC != TACGooglePixel8 || prof.UserAgent != UAGooglePixel8 {
				t.Fatalf("mismatched Pixel 8 profile: %+v", prof)
			}
		default:
			t.Fatalf("iteration %d: unexpected IMEI prefix in %q", i, prof.IMEI)
		}
	}

	if !seenIPhone || !seenPixel8 {
		t.Fatalf("expected both TAC presets to be generated over 200 samples (iphone=%v, pixel8=%v)", seenIPhone, seenPixel8)
	}
}

func TestResolveUserAgentPrecedence(t *testing.T) {
	if got := ResolveUserAgent("CustomLineUA/1.0", UAGooglePixel8); got != "CustomLineUA/1.0" {
		t.Fatalf("got %q, want CustomLineUA/1.0", got)
	}
	if got := ResolveUserAgent("   ", UAGooglePixel8); got != UAGooglePixel8 {
		t.Fatalf("got %q, want %q", got, UAGooglePixel8)
	}
	if got := ResolveUserAgent("", "   "); got != DefaultSIPUserAgent {
		t.Fatalf("got %q, want %q", got, DefaultSIPUserAgent)
	}
}

func TestUpsertLineAndLoadOrInitDeviceProfileBehavior(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	mgr, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	// 1. Creating a line with empty IMEI auto-generates random IMEI, IMEISV, and matching UA.
	created, err := mgr.UpsertLine(LineConfig{
		ID:      "1",
		Name:    "Line 1",
		Enabled: true,
		ICCID:   "8944100000000000001",
		IMSI:    "234100000000001",
		MCC:     "234",
		MNC:     "10",
	})
	if err != nil {
		t.Fatalf("UpsertLine create: %v", err)
	}
	if !ValidateIMEILuhn(created.IMEI) {
		t.Fatalf("expected valid generated IMEI, got %q", created.IMEI)
	}
	if len(created.IMEISV) != 16 || !strings.HasPrefix(created.IMEISV, created.IMEI[:14]) {
		t.Fatalf("expected derived IMEISV matching IMEI %q, got %q", created.IMEI, created.IMEISV)
	}
	if strings.HasPrefix(created.IMEI, TACAppleIPhone) && created.UserAgent != UAAppleIPhone {
		t.Fatalf("expected iPhone UA for %q, got %q", created.IMEI, created.UserAgent)
	}
	if strings.HasPrefix(created.IMEI, TACGooglePixel8) && created.UserAgent != UAGooglePixel8 {
		t.Fatalf("expected Pixel 8 UA for %q, got %q", created.IMEI, created.UserAgent)
	}

	// 2. Saving a line with explicit IMEI and empty UserAgent preserves empty UserAgent across reload,
	//    and ResolveUserAgent falls back to global default_user_agent.
	explicitIMEI, err := GenerateIMEIWithTAC(TACAppleIPhone)
	if err != nil {
		t.Fatalf("GenerateIMEIWithTAC: %v", err)
	}
	mgr.UpdateGlobal(func(c *Config) {
		c.SIP.DefaultUserAgent = "GlobalCustomUA/9.9"
	})
	line2, err := mgr.UpsertLine(LineConfig{
		ID:        "2",
		Name:      "Line 2",
		Enabled:   true,
		ICCID:     "8944100000000000002",
		IMSI:      "234100000000002",
		MCC:       "234",
		MNC:       "10",
		IMEI:      explicitIMEI,
		UserAgent: "",
	})
	if err != nil {
		t.Fatalf("UpsertLine line2: %v", err)
	}
	if line2.UserAgent != "" {
		t.Fatalf("expected empty per-line user_agent to remain empty, got %q", line2.UserAgent)
	}

	reloaded, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("reload LoadOrInit: %v", err)
	}
	got2, ok := reloaded.GetLine("2")
	if !ok {
		t.Fatal("line 2 missing after reload")
	}
	if got2.UserAgent != "" {
		t.Fatalf("expected empty line2 user_agent after reload, got %q", got2.UserAgent)
	}
	if eff := ResolveUserAgent(got2.UserAgent, reloaded.Snapshot().SIP.DefaultUserAgent); eff != "GlobalCustomUA/9.9" {
		t.Fatalf("expected global fallback UA GlobalCustomUA/9.9, got %q", eff)
	}

	// 3. Updating IMEI on an existing line refreshes IMEISV instead of keeping the old prefix.
	newIMEI, err := GenerateIMEIWithTAC(TACGooglePixel8)
	if err != nil {
		t.Fatalf("GenerateIMEIWithTAC new: %v", err)
	}
	line2Updated := got2
	line2Updated.IMEI = newIMEI
	savedUpdated, err := reloaded.UpsertLine(line2Updated)
	if err != nil {
		t.Fatalf("UpsertLine update IMEI: %v", err)
	}
	if !strings.HasPrefix(savedUpdated.IMEISV, newIMEI[:14]) || len(savedUpdated.IMEISV) != 16 {
		t.Fatalf("expected IMEISV refreshed for %q, got %q", newIMEI, savedUpdated.IMEISV)
	}

	// 4. Loading a YAML file with a line missing IMEI generates and persists IMEI + matching UA.
	missingIMEIPath := filepath.Join(t.TempDir(), "legacy.yaml")
	yamlContent := "lines:\n  - id: \"legacy\"\n    name: \"Legacy\"\n    enabled: true\n    imsi: \"234100000000003\"\n    mcc: \"234\"\n    mnc: \"10\"\n"
	if err := os.WriteFile(missingIMEIPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyMgr, err := LoadOrInit(missingIMEIPath)
	if err != nil {
		t.Fatalf("LoadOrInit legacy: %v", err)
	}
	legacyLine, ok := legacyMgr.GetLine("legacy")
	if !ok {
		t.Fatal("legacy line missing")
	}
	if !ValidateIMEILuhn(legacyLine.IMEI) || legacyLine.UserAgent == "" {
		t.Fatalf("expected generated IMEI and UA for legacy line, got imei=%q ua=%q", legacyLine.IMEI, legacyLine.UserAgent)
	}
	rawPersisted, err := os.ReadFile(missingIMEIPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawPersisted), legacyLine.IMEI) {
		t.Fatalf("expected generated IMEI %q persisted to %s:\n%s", legacyLine.IMEI, missingIMEIPath, rawPersisted)
	}
}
