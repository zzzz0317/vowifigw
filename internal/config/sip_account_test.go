package config

import (
	"errors"
	"path/filepath"
	"testing"
)

func TestUpsertLineRejectsEmptySIPAccountPassword(t *testing.T) {
	cfgMgr, err := LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	line := LineConfig{
		ID:    "1",
		Name:  "Test",
		ICCID: "8944100000000000001",
		IMSI:  "234100000000001",
		SIPAccounts: []SIPAccount{{
			Username: "alice",
			Password: "",
		}},
	}
	if _, err := cfgMgr.UpsertLine(line); !errors.Is(err, ErrInvalidSIPAccount) {
		t.Fatalf("UpsertLine error = %v, want ErrInvalidSIPAccount", err)
	}
}

func TestUpsertLineAcceptsNonEmptySIPAccount(t *testing.T) {
	cfgMgr, err := LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	line := LineConfig{
		ID:    "1",
		Name:  "Test",
		ICCID: "8944100000000000001",
		IMSI:  "234100000000001",
		SIPAccounts: []SIPAccount{{
			Username: "alice",
			Password: "sip-secret-2026",
		}},
	}
	saved, err := cfgMgr.UpsertLine(line)
	if err != nil {
		t.Fatalf("UpsertLine: %v", err)
	}
	if len(saved.SIPAccounts) != 1 || saved.SIPAccounts[0].Password == "" {
		t.Fatalf("unexpected saved line: %+v", saved)
	}
}

func TestUpsertLineRejectsDuplicateSIPAccount(t *testing.T) {
	cfgMgr, err := LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	line := LineConfig{
		ID:    "1",
		Name:  "Test",
		ICCID: "8944100000000000001",
		IMSI:  "234100000000001",
		SIPAccounts: []SIPAccount{
			{Username: "alice", Password: "sip-secret-1"},
			{Username: "alice", Password: "sip-secret-2"},
		},
	}
	if _, err := cfgMgr.UpsertLine(line); !errors.Is(err, ErrInvalidSIPAccount) {
		t.Fatalf("UpsertLine error = %v, want ErrInvalidSIPAccount", err)
	}
}

func TestUpsertLinePreservesBlankSIPPasswordForExistingUsername(t *testing.T) {
	cfgMgr, err := LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	line := LineConfig{
		ID:    "1",
		Name:  "Test",
		ICCID: "8944100000000000001",
		IMSI:  "234100000000001",
		SIPAccounts: []SIPAccount{{
			Username: "alice",
			Password: "sip-secret-2026",
		}},
	}
	created, err := cfgMgr.UpsertLine(line)
	if err != nil {
		t.Fatalf("UpsertLine create: %v", err)
	}
	webrtcPassword := created.WebRTC.Password
	if webrtcPassword == "" {
		t.Fatal("expected generated WebRTC password")
	}

	update := LineConfig{
		ID:    "1",
		Name:  "Test updated",
		ICCID: "8944100000000000001",
		IMSI:  "234100000000001",
		SIPAccounts: []SIPAccount{{
			Username: "alice",
			Password: "",
		}},
		WebRTC: WebRTCLineSetup{Enabled: true, Username: created.WebRTC.Username},
	}
	saved, err := cfgMgr.UpsertLine(update)
	if err != nil {
		t.Fatalf("UpsertLine update: %v", err)
	}
	if saved.SIPAccounts[0].Password != "sip-secret-2026" {
		t.Fatalf("SIP password was not preserved: %+v", saved.SIPAccounts)
	}
	if !saved.SIPAccounts[0].HasPassword {
		t.Fatal("expected SIP account has_password=true")
	}
	if saved.WebRTC.Password != webrtcPassword {
		t.Fatal("WebRTC password was not preserved")
	}

	update.SIPAccounts = []SIPAccount{{Username: "bob", Password: ""}}
	if _, err := cfgMgr.UpsertLine(update); !errors.Is(err, ErrInvalidSIPAccount) {
		t.Fatalf("new username with blank password error = %v, want ErrInvalidSIPAccount", err)
	}
}
