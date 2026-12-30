package config

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestUpsertLineRejectsEmptyICCIDOrIMSI(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	cases := []struct {
		name  string
		iccid string
		imsi  string
	}{
		{name: "both empty", iccid: "", imsi: ""},
		{name: "both whitespace", iccid: "   ", imsi: "  \t "},
		{name: "empty iccid", iccid: "", imsi: "234100000000001"},
		{name: "empty imsi", iccid: "8944100000000000001", imsi: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := cfgMgr.UpsertLine(LineConfig{
				Name:  "Invalid",
				ICCID: tc.iccid,
				IMSI:  tc.imsi,
			}); !errors.Is(err, ErrInvalidLineIdentity) {
				t.Fatalf("UpsertLine(%q, %q) err = %v, want ErrInvalidLineIdentity", tc.iccid, tc.imsi, err)
			}
		})
	}

	if got := cfgMgr.Snapshot().Lines; len(got) != 0 {
		t.Fatalf("expected no lines in memory, got %+v", got)
	}
	reloaded, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("reload LoadOrInit: %v", err)
	}
	if got := reloaded.Snapshot().Lines; len(got) != 0 {
		t.Fatalf("expected no lines on disk, got %+v", got)
	}
}

func TestUpsertLineTrimsIdentityAndRejectsClearingOnUpdate(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	created, err := cfgMgr.UpsertLine(LineConfig{
		ID:    "1",
		Name:  "Valid",
		ICCID: "  8944100000000000001  ",
		IMSI:  "  234100000000001  ",
	})
	if err != nil {
		t.Fatalf("UpsertLine create: %v", err)
	}
	if created.ICCID != "8944100000000000001" || created.IMSI != "234100000000001" {
		t.Fatalf("expected trimmed identity, got iccid=%q imsi=%q", created.ICCID, created.IMSI)
	}

	for _, tc := range []struct {
		name  string
		iccid string
		imsi  string
	}{
		{name: "clear iccid", iccid: "", imsi: "234100000000001"},
		{name: "clear imsi", iccid: "8944100000000000001", imsi: "   "},
		{name: "clear both", iccid: "", imsi: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := cfgMgr.UpsertLine(LineConfig{
				ID:    "1",
				Name:  "Modified",
				ICCID: tc.iccid,
				IMSI:  tc.imsi,
			}); !errors.Is(err, ErrInvalidLineIdentity) {
				t.Fatalf("UpsertLine update(%q, %q) err = %v, want ErrInvalidLineIdentity", tc.iccid, tc.imsi, err)
			}
		})
	}

	got, ok := cfgMgr.GetLine("1")
	if !ok {
		t.Fatal("expected line 1 to remain saved")
	}
	if got.Name != "Valid" || got.ICCID != "8944100000000000001" || got.IMSI != "234100000000001" {
		t.Fatalf("line 1 was mutated by rejected updates: %+v", got)
	}
}

func TestLoadOrInitAllowsLegacyEmptyLineForRemoval(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "legacy.yaml")
	yamlContent := "lines:\n  - id: \"legacy-empty\"\n    name: \"Empty\"\n    enabled: false\n    iccid: \"\"\n    imsi: \"\"\n"
	if err := os.WriteFile(cfgPath, []byte(yamlContent), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgMgr, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit legacy empty line failed: %v", err)
	}
	if _, ok := cfgMgr.GetLine("legacy-empty"); !ok {
		t.Fatal("expected legacy empty line to load so it can be stopped or deleted")
	}
	if !cfgMgr.DeleteLine("legacy-empty") {
		t.Fatal("expected DeleteLine to remove legacy empty line")
	}

	reloaded, err := LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("reload after delete: %v", err)
	}
	if got := reloaded.Snapshot().Lines; len(got) != 0 {
		t.Fatalf("expected legacy empty line removed, got %+v", got)
	}
}
