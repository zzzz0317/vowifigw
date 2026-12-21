// Package auth provides management-console password verification, server-side
// sessions, and login rate limiting.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	hashAlgorithm     = "pbkdf2-sha256"
	hashIterations    = 600_000
	hashSaltBytes     = 16
	hashKeyBytes      = 32
	minIterations     = 100_000
	maxIterations     = 2_000_000
	sessionTokenBytes = 32
	defaultSessionTTL = 12 * time.Hour
	maxSessions       = 256
	minPasswordRunes  = 12
	maxPasswordRunes  = 256
	maxUsernameRunes  = 64

	loginMaxFailures = 5
	loginWindow      = 10 * time.Minute
	loginBlock       = 5 * time.Minute
)

var (
	// ErrEmptyPassword is returned when a blank password is supplied.
	ErrEmptyPassword = errors.New("auth: password must not be empty")
	// ErrInvalidHash is returned when a stored password hash cannot be parsed.
	ErrInvalidHash = errors.New("auth: invalid password hash")
	// ErrInvalidCurrentPassword is returned when the presented current password is wrong.
	ErrInvalidCurrentPassword = errors.New("auth: invalid current password")
	// ErrInvalidUsername is returned when a new management username is malformed.
	ErrInvalidUsername = errors.New("auth: invalid username")
	// ErrWeakPassword is returned when a new password is shorter than the policy minimum.
	ErrWeakPassword = errors.New("auth: password must be at least 12 characters")
	// ErrPasswordTooLong is returned when a new password exceeds the supported length.
	ErrPasswordTooLong = errors.New("auth: password is too long")
	// ErrPasswordUnchanged is returned when the new password matches the current password.
	ErrPasswordUnchanged = errors.New("auth: new password must differ from the current password")
	// ErrNoCredentialChanges is returned when neither username nor password would change.
	ErrNoCredentialChanges = errors.New("auth: no credential changes requested")
	// ErrCredentialsChanged is returned when a concurrent update changed the credentials.
	ErrCredentialsChanged = errors.New("auth: credentials changed concurrently")
	// ErrExternallyManaged is returned when environment variables own the credentials.
	ErrExternallyManaged = errors.New("auth: management credentials are managed by environment variables")
)

// HashPassword derives a PBKDF2-HMAC-SHA256 password hash with a random salt.
// The returned format is self-describing so the iteration count and salt can
// be upgraded without changing callers.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", ErrEmptyPassword
	}
	salt := make([]byte, hashSaltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("auth: generate password salt: %w", err)
	}
	key := pbkdf2SHA256([]byte(password), salt, hashIterations, hashKeyBytes)
	return fmt.Sprintf("%s$%d$%s$%s", hashAlgorithm, hashIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key)), nil
}

// VerifyPassword checks password against an encoded hash in constant time.
func VerifyPassword(encoded, password string) bool {
	iterations, salt, want, err := parsePasswordHash(encoded)
	if err != nil {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iterations, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func parsePasswordHash(encoded string) (int, []byte, []byte, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != hashAlgorithm {
		return 0, nil, nil, ErrInvalidHash
	}
	iterations, err := strconv.Atoi(parts[1])
	if err != nil || iterations < minIterations || iterations > maxIterations {
		return 0, nil, nil, ErrInvalidHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return 0, nil, nil, ErrInvalidHash
	}
	key, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(key) < 16 || len(key) > 64 {
		return 0, nil, nil, ErrInvalidHash
	}
	return iterations, salt, key, nil
}

// pbkdf2SHA256 implements RFC 8018 PBKDF2 with HMAC-SHA256.
func pbkdf2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	var blockIndex [4]byte

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		_, _ = prf.Write(salt)
		binary.BigEndian.PutUint32(blockIndex[:], uint32(block))
		_, _ = prf.Write(blockIndex[:])
		u := prf.Sum(nil)
		t := append([]byte(nil), u...)
		for n := 2; n <= iterations; n++ {
			prf.Reset()
			_, _ = prf.Write(u)
			u = prf.Sum(u[:0])
			for i := range t {
				t[i] ^= u[i]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

// GeneratePassword returns a cryptographically random, URL-safe password.
func GeneratePassword() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: generate password: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// ValidatePassword checks the management password length policy.
func ValidatePassword(password string) error {
	n := utf8.RuneCountInString(password)
	if n < minPasswordRunes {
		return ErrWeakPassword
	}
	if n > maxPasswordRunes {
		return ErrPasswordTooLong
	}
	return nil
}

func validateUsername(username string) error {
	if username == "" || utf8.RuneCountInString(username) > maxUsernameRunes {
		return ErrInvalidUsername
	}
	for _, r := range username {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return ErrInvalidUsername
		}
	}
	return nil
}

// Session is an authenticated management-console session.
type Session struct {
	Username  string
	CSRFToken string
	ExpiresAt time.Time
}

type loginRecord struct {
	failures     int
	firstFailure time.Time
	blockedUntil time.Time
	lastSeen     time.Time
}

// Manager holds the configured administrator credential and in-memory
// management sessions. Sessions are intentionally server-side and survive a
// process restart only as a forced re-login.
type Manager struct {
	credMu            sync.RWMutex
	username          string
	passwordHash      string
	externallyManaged bool
	sessionTTL        time.Duration
	now               func() time.Time

	mu       sync.Mutex
	sessions map[string]Session
	logins   map[string]*loginRecord
}

// NewManager validates the configured credential and creates a manager.
func NewManager(username, passwordHash string, sessionTTL time.Duration) (*Manager, error) {
	username = strings.TrimSpace(username)
	if username == "" {
		username = "admin"
	}
	if _, _, _, err := parsePasswordHash(passwordHash); err != nil {
		return nil, err
	}
	if sessionTTL <= 0 {
		sessionTTL = defaultSessionTTL
	}
	if sessionTTL < 5*time.Minute {
		sessionTTL = 5 * time.Minute
	}
	if sessionTTL > 7*24*time.Hour {
		sessionTTL = 7 * 24 * time.Hour
	}
	return &Manager{
		username:     username,
		passwordHash: passwordHash,
		sessionTTL:   sessionTTL,
		now:          time.Now,
		sessions:     make(map[string]Session),
		logins:       make(map[string]*loginRecord),
	}, nil
}

// Username returns the configured administrator username.
func (m *Manager) Username() string {
	m.credMu.RLock()
	defer m.credMu.RUnlock()
	return m.username
}

// Authenticate validates both the username and password. The password KDF is
// always executed so a wrong username is not distinguishable by timing.
func (m *Manager) Authenticate(username, password string) bool {
	m.credMu.RLock()
	expectedUsername := m.username
	passwordHash := m.passwordHash
	m.credMu.RUnlock()
	userOK := subtle.ConstantTimeCompare([]byte(username), []byte(expectedUsername)) == 1
	passwordOK := VerifyPassword(passwordHash, password)
	return userOK && passwordOK
}

// SetExternallyManaged marks credentials as controlled by environment
// variables. In that case runtime updates are rejected because they would be
// overwritten on the next restart.
func (m *Manager) SetExternallyManaged(managed bool) {
	m.credMu.Lock()
	m.externallyManaged = managed
	m.credMu.Unlock()
}

// ExternallyManaged reports whether environment variables own the credentials.
func (m *Manager) ExternallyManaged() bool {
	m.credMu.RLock()
	defer m.credMu.RUnlock()
	return m.externallyManaged
}

// ChangeCredentials verifies the current password, updates the username and/or
// password, persists the new credential through persist, and revokes every
// other management session. The caller's current session is retained because
// it has just re-proved knowledge of the existing password.
func (m *Manager) ChangeCredentials(
	currentPassword, newUsername, newPassword, currentToken string,
	persist func(username, passwordHash string) error,
) ([]string, error) {
	if m.ExternallyManaged() {
		return nil, ErrExternallyManaged
	}

	m.credMu.RLock()
	oldUsername, oldHash := m.username, m.passwordHash
	m.credMu.RUnlock()
	if !VerifyPassword(oldHash, currentPassword) {
		return nil, ErrInvalidCurrentPassword
	}

	newUsername = strings.TrimSpace(newUsername)
	if err := validateUsername(newUsername); err != nil {
		return nil, err
	}

	newHash := oldHash
	passwordChanged := false
	if newPassword != "" {
		if err := ValidatePassword(newPassword); err != nil {
			return nil, err
		}
		if VerifyPassword(oldHash, newPassword) {
			return nil, ErrPasswordUnchanged
		}
		derived, err := HashPassword(newPassword)
		if err != nil {
			return nil, err
		}
		newHash = derived
		passwordChanged = true
	}
	if !passwordChanged && newUsername == oldUsername {
		return nil, ErrNoCredentialChanges
	}

	m.credMu.Lock()
	if m.username != oldUsername || m.passwordHash != oldHash {
		m.credMu.Unlock()
		return nil, ErrCredentialsChanged
	}
	m.username = newUsername
	m.passwordHash = newHash
	if persist != nil {
		if err := persist(newUsername, newHash); err != nil {
			m.username = oldUsername
			m.passwordHash = oldHash
			m.credMu.Unlock()
			return nil, err
		}
	}

	m.mu.Lock()
	revoked := make([]string, 0, len(m.sessions))
	for token, session := range m.sessions {
		if token == currentToken {
			session.Username = newUsername
			m.sessions[token] = session
			continue
		}
		revoked = append(revoked, token)
		delete(m.sessions, token)
	}
	m.logins = make(map[string]*loginRecord)
	m.mu.Unlock()
	m.credMu.Unlock()

	return revoked, nil
}

// CreateSession creates a new random session and CSRF token.
func (m *Manager) CreateSession() (Session, string, error) {
	token, err := randomToken(sessionTokenBytes)
	if err != nil {
		return Session{}, "", err
	}
	csrf, err := randomToken(sessionTokenBytes)
	if err != nil {
		return Session{}, "", err
	}
	now := m.now()
	session := Session{
		Username:  m.Username(),
		CSRFToken: csrf,
		ExpiresAt: now.Add(m.sessionTTL),
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.purgeExpiredLocked(now)
	if len(m.sessions) >= maxSessions {
		m.evictOldestLocked()
	}
	m.sessions[token] = session
	return session, token, nil
}

// LookupSession returns a valid session by opaque token.
func (m *Manager) LookupSession(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	session, ok := m.sessions[token]
	if !ok {
		return Session{}, false
	}
	if !now.Before(session.ExpiresAt) {
		delete(m.sessions, token)
		return Session{}, false
	}
	return session, true
}

// RevokeSession deletes one session.
func (m *Manager) RevokeSession(token string) {
	if token == "" {
		return
	}
	m.mu.Lock()
	delete(m.sessions, token)
	m.mu.Unlock()
}

// ValidCSRF checks a presented CSRF token against the session-bound value.
func ValidCSRF(session Session, presented string) bool {
	if session.CSRFToken == "" || presented == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(session.CSRFToken), []byte(presented)) == 1
}

func (m *Manager) purgeExpiredLocked(now time.Time) {
	for token, session := range m.sessions {
		if !now.Before(session.ExpiresAt) {
			delete(m.sessions, token)
		}
	}
}

func (m *Manager) evictOldestLocked() {
	var oldestToken string
	var oldest time.Time
	for token, session := range m.sessions {
		if oldestToken == "" || session.ExpiresAt.Before(oldest) {
			oldestToken, oldest = token, session.ExpiresAt
		}
	}
	if oldestToken != "" {
		delete(m.sessions, oldestToken)
	}
}

// LoginAllowed reports whether an IP may currently attempt a login.
func (m *Manager) LoginAllowed(ip string) (bool, time.Duration) {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cleanupLoginsLocked(now)
	record, ok := m.logins[ip]
	if !ok {
		return true, 0
	}
	if now.Before(record.blockedUntil) {
		return false, record.blockedUntil.Sub(now)
	}
	if !record.firstFailure.IsZero() && now.Sub(record.firstFailure) > loginWindow {
		delete(m.logins, ip)
	}
	return true, 0
}

// RecordLoginFailure records a failed attempt and returns the block duration
// if the IP has now reached the failure threshold.
func (m *Manager) RecordLoginFailure(ip string) time.Duration {
	now := m.now()
	m.mu.Lock()
	defer m.mu.Unlock()
	record, ok := m.logins[ip]
	if !ok || now.Sub(record.firstFailure) > loginWindow {
		record = &loginRecord{firstFailure: now}
		m.logins[ip] = record
	}
	record.failures++
	record.lastSeen = now
	if record.failures >= loginMaxFailures {
		record.blockedUntil = now.Add(loginBlock)
		record.failures = 0
		record.firstFailure = time.Time{}
		return loginBlock
	}
	return 0
}

// RecordLoginSuccess clears failed-attempt state after a successful login.
func (m *Manager) RecordLoginSuccess(ip string) {
	m.mu.Lock()
	delete(m.logins, ip)
	m.mu.Unlock()
}

func (m *Manager) cleanupLoginsLocked(now time.Time) {
	if len(m.logins) < 1024 {
		return
	}
	for ip, record := range m.logins {
		if now.Sub(record.lastSeen) > 2*loginWindow &&
			(record.blockedUntil.IsZero() || now.After(record.blockedUntil)) {
			delete(m.logins, ip)
		}
	}
}

func randomToken(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: generate random token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
