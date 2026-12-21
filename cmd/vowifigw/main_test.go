package main

import (
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/zzzz0317/vowifigw/internal/auth"
	"github.com/zzzz0317/vowifigw/internal/config"
)

func captureAdminAuthOutput(t *testing.T, cfgMgr *config.Manager) (*auth.Manager, string) {
	t.Helper()
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	oldStderr := os.Stderr
	os.Stderr = writer
	manager, authErr := configureAdminAuth(cfgMgr, nil)
	os.Stderr = oldStderr
	_ = writer.Close()
	output, readErr := io.ReadAll(reader)
	_ = reader.Close()
	if authErr != nil {
		t.Fatalf("configureAdminAuth: %v", authErr)
	}
	if readErr != nil {
		t.Fatalf("read generated credential output: %v", readErr)
	}
	return manager, string(output)
}

func TestConfigureAdminAuthGeneratesPasswordOnceAndPersistsHash(t *testing.T) {
	t.Setenv("VOWIFIGW_ADMIN_PASSWORD", "")
	t.Setenv("VOWIFIGW_ADMIN_PASSWORD_HASH", "")
	t.Setenv("VOWIFIGW_ADMIN_USERNAME", "")

	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}

	manager, output := captureAdminAuthOutput(t, cfgMgr)
	match := regexp.MustCompile(`Password: (\S+)`).FindStringSubmatch(output)
	if len(match) != 2 || len(match[1]) < 24 {
		t.Fatalf("generated password missing or too short in output: %q", output)
	}
	password := match[1]
	if !manager.Authenticate("admin", password) {
		t.Fatal("generated password does not authenticate")
	}

	rawConfig, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(rawConfig), password) {
		t.Fatal("plaintext generated password was persisted")
	}
	if !strings.Contains(string(rawConfig), "password_hash:") ||
		!strings.Contains(string(rawConfig), "pbkdf2-sha256$") {
		t.Fatalf("generated password hash was not persisted:\n%s", rawConfig)
	}

	// A second startup must reuse the persisted hash and must not print a new password.
	manager2, output2 := captureAdminAuthOutput(t, cfgMgr)
	if strings.TrimSpace(output2) != "" {
		t.Fatalf("password was printed again on restart: %q", output2)
	}
	if !manager2.Authenticate("admin", password) {
		t.Fatal("persisted password hash no longer authenticates")
	}
}

func TestConfigureAdminAuthRejectsShortEnvPassword(t *testing.T) {
	t.Setenv("VOWIFIGW_ADMIN_PASSWORD", "too-short")
	t.Setenv("VOWIFIGW_ADMIN_PASSWORD_HASH", "")
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	if _, err := configureAdminAuth(cfgMgr, nil); err == nil {
		t.Fatal("short admin password was accepted")
	}
	if _, ok := os.LookupEnv("VOWIFIGW_ADMIN_PASSWORD"); ok {
		t.Fatal("admin password environment variable was left in the process environment")
	}
}
