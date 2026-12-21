package auth

import (
	"encoding/hex"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestPBKDF2SHA256Vector(t *testing.T) {
	// RFC 7914 §11 PBKDF2-HMAC-SHA256 test vector.
	got := pbkdf2SHA256([]byte("passwd"), []byte("salt"), 1, 64)
	want, err := hex.DecodeString("55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("PBKDF2 output mismatch:\n got %x\nwant %x", got, want)
	}
}

func TestHashPassword(t *testing.T) {
	const password = "correct horse battery staple"
	hash, err := HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if strings.Contains(hash, password) {
		t.Fatal("password hash contains plaintext password")
	}
	if !VerifyPassword(hash, password) {
		t.Fatal("VerifyPassword rejected the correct password")
	}
	if VerifyPassword(hash, password+"x") {
		t.Fatal("VerifyPassword accepted an incorrect password")
	}
	if VerifyPassword("not-a-hash", password) {
		t.Fatal("VerifyPassword accepted a malformed hash")
	}
}

func TestSessionLifecycle(t *testing.T) {
	hash, err := HashPassword("test-password")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	mgr.now = func() time.Time { return now }

	session, token, err := mgr.CreateSession()
	if err != nil {
		t.Fatal(err)
	}
	if token == "" || session.CSRFToken == "" {
		t.Fatal("empty session or CSRF token")
	}
	if _, ok := mgr.LookupSession(token); !ok {
		t.Fatal("new session not found")
	}
	if !ValidCSRF(session, session.CSRFToken) || ValidCSRF(session, "wrong") {
		t.Fatal("CSRF validation is incorrect")
	}

	now = now.Add(time.Hour)
	if _, ok := mgr.LookupSession(token); ok {
		t.Fatal("expired session still accepted")
	}

	_, token2, err := mgr.CreateSession()
	if err != nil {
		t.Fatal(err)
	}
	mgr.RevokeSession(token2)
	if _, ok := mgr.LookupSession(token2); ok {
		t.Fatal("revoked session still accepted")
	}
}

func TestLoginRateLimit(t *testing.T) {
	hash, err := HashPassword("test-password")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_700_000_000, 0)
	mgr.now = func() time.Time { return now }

	for i := 0; i < loginMaxFailures; i++ {
		if allowed, _ := mgr.LoginAllowed("192.0.2.10"); !allowed {
			t.Fatalf("login unexpectedly blocked after %d failures", i)
		}
		mgr.RecordLoginFailure("192.0.2.10")
	}
	if allowed, retry := mgr.LoginAllowed("192.0.2.10"); allowed || retry <= 0 {
		t.Fatalf("login should be blocked, allowed=%v retry=%v", allowed, retry)
	}

	now = now.Add(loginBlock)
	if allowed, _ := mgr.LoginAllowed("192.0.2.10"); !allowed {
		t.Fatal("login did not become available after the block expired")
	}
	mgr.RecordLoginSuccess("192.0.2.10")
	if record, ok := mgr.logins["192.0.2.10"]; ok && record.failures != 0 {
		t.Fatal("successful login did not clear failures")
	}
}

func TestAuthenticateAlwaysRunsPasswordCheck(t *testing.T) {
	hash, err := HashPassword("test-password")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !mgr.Authenticate("admin", "test-password") {
		t.Fatal("correct credentials rejected")
	}
	if mgr.Authenticate("other", "test-password") {
		t.Fatal("wrong username accepted")
	}
	if mgr.Authenticate("admin", "test-password2") {
		t.Fatal("wrong password accepted")
	}
}

func TestChangeCredentials(t *testing.T) {
	const oldPassword = "test-password"
	const newPassword = "new-test-password-2026"
	hash, err := HashPassword(oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, currentToken, err := mgr.CreateSession()
	if err != nil {
		t.Fatal(err)
	}
	_, otherToken, err := mgr.CreateSession()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := mgr.ChangeCredentials("wrong", "admin", newPassword, currentToken, nil); !errors.Is(err, ErrInvalidCurrentPassword) {
		t.Fatalf("wrong current password error = %v", err)
	}
	if _, err := mgr.ChangeCredentials(oldPassword, "bad user", newPassword, currentToken, nil); !errors.Is(err, ErrInvalidUsername) {
		t.Fatalf("invalid username error = %v", err)
	}
	if _, err := mgr.ChangeCredentials(oldPassword, "admin", "short", currentToken, nil); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak password error = %v", err)
	}
	if _, err := mgr.ChangeCredentials(oldPassword, "admin", oldPassword, currentToken, nil); !errors.Is(err, ErrPasswordUnchanged) {
		t.Fatalf("unchanged password error = %v", err)
	}
	if _, err := mgr.ChangeCredentials(oldPassword, "admin", "", currentToken, nil); !errors.Is(err, ErrNoCredentialChanges) {
		t.Fatalf("no-change error = %v", err)
	}

	var persistedUsername, persistedHash string
	revoked, err := mgr.ChangeCredentials(oldPassword, "operator", newPassword, currentToken,
		func(username, passwordHash string) error {
			persistedUsername, persistedHash = username, passwordHash
			return nil
		})
	if err != nil {
		t.Fatalf("ChangeCredentials: %v", err)
	}
	if len(revoked) != 1 || revoked[0] != otherToken {
		t.Fatalf("revoked sessions = %v, want only the other session", revoked)
	}
	if persistedUsername != "operator" || !VerifyPassword(persistedHash, newPassword) {
		t.Fatal("persist callback did not receive the new username and password hash")
	}
	if _, ok := mgr.LookupSession(currentToken); !ok {
		t.Fatal("current session was revoked")
	}
	if _, ok := mgr.LookupSession(otherToken); ok {
		t.Fatal("other session was not revoked")
	}
	session, _ := mgr.LookupSession(currentToken)
	if session.Username != "operator" {
		t.Fatalf("current session username = %q, want operator", session.Username)
	}
	if !mgr.Authenticate("operator", newPassword) {
		t.Fatal("new credentials do not authenticate")
	}
	if mgr.Authenticate("admin", oldPassword) || mgr.Authenticate("operator", oldPassword) {
		t.Fatal("old credentials still authenticate")
	}
}

func TestChangeCredentialsRollsBackPersistFailure(t *testing.T) {
	const oldPassword = "test-password"
	hash, err := HashPassword(oldPassword)
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	_, token, err := mgr.CreateSession()
	if err != nil {
		t.Fatal(err)
	}
	_, otherToken, err := mgr.CreateSession()
	if err != nil {
		t.Fatal(err)
	}

	persistErr := errors.New("disk full")
	_, err = mgr.ChangeCredentials(oldPassword, "operator", "new-test-password-2026", token,
		func(_, _ string) error { return persistErr })
	if !errors.Is(err, persistErr) {
		t.Fatalf("persist failure error = %v", err)
	}
	if mgr.Username() != "admin" || !mgr.Authenticate("admin", oldPassword) {
		t.Fatal("credentials were not rolled back after persist failure")
	}
	if _, ok := mgr.LookupSession(otherToken); !ok {
		t.Fatal("sessions were revoked despite persist failure")
	}
}

func TestChangeCredentialsRejectsExternallyManaged(t *testing.T) {
	hash, err := HashPassword("test-password")
	if err != nil {
		t.Fatal(err)
	}
	mgr, err := NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	mgr.SetExternallyManaged(true)
	if _, err := mgr.ChangeCredentials("test-password", "operator", "new-test-password-2026", "", nil); !errors.Is(err, ErrExternallyManaged) {
		t.Fatalf("external credential error = %v", err)
	}
}
