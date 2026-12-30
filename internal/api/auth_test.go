package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zzzz0317/vowifigw/internal/auth"
	"github.com/zzzz0317/vowifigw/internal/config"
)

const testAdminPassword = "correct-horse-battery-staple"

func newAuthTestManager(t *testing.T) *auth.Manager {
	t.Helper()
	hash, err := auth.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	mgr, err := auth.NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	return mgr
}

func newAuthTestServer(t *testing.T) *Server {
	t.Helper()
	s := &Server{
		authMgr: newAuthTestManager(t),
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s
}

func TestManagementRoutesRequireAuthentication(t *testing.T) {
	s := newAuthTestServer(t)
	handler := s.Handler()

	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/lines"},
		{http.MethodGet, "/api/settings"},
		{http.MethodGet, "/api/logs"},
		{http.MethodGet, "/api/messages/threads"},
		{http.MethodGet, "/api/esim/status"},
		{http.MethodPost, "/api/lines"},
		{http.MethodPost, "/api/esim/exec"},
		{http.MethodGet, "/api/unknown-future-route"},
		{http.MethodGet, "/ws"},
		{http.MethodGet, "/ws/phone"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s: got status %d, want 401", tc.method, tc.path, rec.Code)
		}
	}
}

func TestPublicHealthAndSessionBootstrap(t *testing.T) {
	s := newAuthTestServer(t)
	handler := s.Handler()

	req := httptest.NewRequest(http.MethodGet, "/api/health", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("health status = %d", rec.Code)
	}
	var health map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &health); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if _, ok := health["hal_driver"]; ok {
		t.Fatal("public health endpoint leaks hal_driver")
	}
	if _, ok := health["lines"]; ok {
		t.Fatal("public health endpoint leaks line count")
	}

	req = httptest.NewRequest(http.MethodGet, "/api/auth/session", nil)
	rec = httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("session status = %d", rec.Code)
	}
	var session map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &session); err != nil {
		t.Fatalf("decode session: %v", err)
	}
	if authenticated, _ := session["authenticated"].(bool); authenticated {
		t.Fatal("anonymous session reported as authenticated")
	}
}

func TestLoginSessionCSRFAndLogout(t *testing.T) {
	s := newAuthTestServer(t)
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar

	loginBody := []byte(`{"username":"admin","password":"` + testAdminPassword + `"}`)
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("login request: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("login status = %d, body = %s", resp.StatusCode, body)
	}
	var loginResp struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
		CSRFToken     string `json:"csrf_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&loginResp); err != nil {
		t.Fatalf("decode login: %v", err)
	}
	if !loginResp.Authenticated || loginResp.Username != "admin" || loginResp.CSRFToken == "" {
		t.Fatalf("unexpected login response: %+v", loginResp)
	}

	// The session cookie must be HttpOnly, SameSite=Strict, and scoped to /.
	var sessionCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("login did not set a session cookie")
	}
	if !sessionCookie.HttpOnly || sessionCookie.SameSite != http.SameSiteStrictMode || sessionCookie.Path != "/" {
		t.Fatalf("session cookie attributes are not hardened: %+v", sessionCookie)
	}

	// Reading session state with the cookie succeeds.
	resp2, err := client.Get(ts.URL + "/api/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	var sessionResp struct {
		Authenticated bool   `json:"authenticated"`
		CSRFToken     string `json:"csrf_token"`
	}
	if err := json.NewDecoder(resp2.Body).Decode(&sessionResp); err != nil {
		t.Fatal(err)
	}
	if !sessionResp.Authenticated || sessionResp.CSRFToken != loginResp.CSRFToken {
		t.Fatalf("session lookup failed: %+v", sessionResp)
	}

	// A state-changing request without the session-bound CSRF token is rejected.
	req3, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/readers/scan", strings.NewReader("{}"))
	req3.Header.Set("Content-Type", "application/json")
	resp3, err := client.Do(req3)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("POST without CSRF status = %d, want 403", resp3.StatusCode)
	}

	// Logout requires CSRF and invalidates the session.
	req4, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/logout", nil)
	req4.Header.Set(csrfHeaderName, loginResp.CSRFToken)
	resp4, err := client.Do(req4)
	if err != nil {
		t.Fatal(err)
	}
	resp4.Body.Close()
	if resp4.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d", resp4.StatusCode)
	}

	resp5, err := client.Get(ts.URL + "/api/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer resp5.Body.Close()
	var afterLogout struct {
		Authenticated bool `json:"authenticated"`
	}
	if err := json.NewDecoder(resp5.Body).Decode(&afterLogout); err != nil {
		t.Fatal(err)
	}
	if afterLogout.Authenticated {
		t.Fatal("session remained valid after logout")
	}
}

func TestLoginFailuresAreRateLimited(t *testing.T) {
	s := newAuthTestServer(t)
	for i := 0; i < 5; i++ {
		s.authMgr.RecordLoginFailure("192.0.2.10")
	}
	req := httptest.NewRequest(http.MethodPost, "/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`))
	req.RemoteAddr = "192.0.2.10:4444"
	rec := httptest.NewRecorder()
	s.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("login status = %d, want 429", rec.Code)
	}
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("rate-limited response missing Retry-After")
	}
}

func TestChangeCredentialsEndpoint(t *testing.T) {
	s := newAuthTestServer(t)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	s.cfgMgr = cfgMgr
	_, otherToken, err := s.authMgr.CreateSession()
	if err != nil {
		t.Fatal(err)
	}

	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	jar, _ := cookiejar.New(nil)
	client := ts.Client()
	client.Jar = jar

	loginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	defer loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", loginResp.StatusCode)
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(loginResp.Body).Decode(&loginBody); err != nil {
		t.Fatal(err)
	}

	postCredentials := func(body string) (*http.Response, error) {
		req, err := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/credentials", strings.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set(csrfHeaderName, loginBody.CSRFToken)
		return client.Do(req)
	}

	wrongResp, err := postCredentials(`{"current_password":"wrong","username":"admin","new_password":""}`)
	if err != nil {
		t.Fatal(err)
	}
	wrongResp.Body.Close()
	if wrongResp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong current password status = %d, want 403", wrongResp.StatusCode)
	}

	const newPassword = "new-e2e-password-2026"
	okResp, err := postCredentials(`{"current_password":"` + testAdminPassword +
		`","username":"operator","new_password":"` + newPassword + `"}`)
	if err != nil {
		t.Fatal(err)
	}
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(okResp.Body)
		t.Fatalf("credential update status = %d, body = %s", okResp.StatusCode, body)
	}
	var updateBody struct {
		OK       bool   `json:"ok"`
		Username string `json:"username"`
	}
	if err := json.NewDecoder(okResp.Body).Decode(&updateBody); err != nil {
		t.Fatal(err)
	}
	if !updateBody.OK || updateBody.Username != "operator" {
		t.Fatalf("unexpected credential update response: %+v", updateBody)
	}
	if s.authMgr.Authenticate("admin", testAdminPassword) {
		t.Fatal("old credentials still authenticate")
	}
	if !s.authMgr.Authenticate("operator", newPassword) {
		t.Fatal("new credentials do not authenticate")
	}
	if _, ok := s.authMgr.LookupSession(otherToken); ok {
		t.Fatal("other session was not revoked")
	}

	// The caller's session remains valid and reflects the new username.
	sessionResp, err := client.Get(ts.URL + "/api/auth/session")
	if err != nil {
		t.Fatal(err)
	}
	defer sessionResp.Body.Close()
	var sessionBody struct {
		Authenticated bool   `json:"authenticated"`
		Username      string `json:"username"`
	}
	if err := json.NewDecoder(sessionResp.Body).Decode(&sessionBody); err != nil {
		t.Fatal(err)
	}
	if !sessionBody.Authenticated || sessionBody.Username != "operator" {
		t.Fatalf("current session not retained with new username: %+v", sessionBody)
	}

	rawConfig, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(rawConfig), "username: operator") {
		t.Fatalf("new username was not persisted:\n%s", rawConfig)
	}
	if strings.Contains(string(rawConfig), newPassword) {
		t.Fatal("plaintext new password was persisted")
	}
	if !strings.Contains(string(rawConfig), "pbkdf2-sha256$") {
		t.Fatal("new password hash was not persisted")
	}

	s.authMgr.SetExternallyManaged(true)
	managedResp, err := postCredentials(`{"current_password":"` + newPassword +
		`","username":"another-name","new_password":""}`)
	if err != nil {
		t.Fatal(err)
	}
	managedResp.Body.Close()
	if managedResp.StatusCode != http.StatusConflict {
		t.Fatalf("environment-managed credential update status = %d, want 409", managedResp.StatusCode)
	}
}

func TestWebSocketRequiresSessionAndSameOrigin(t *testing.T) {
	mgr := newAuthTestManager(t)
	s := &Server{
		authMgr: mgr,
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		mux:     http.NewServeMux(),
	}
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("GET /ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer conn.CloseNow()
		_ = conn.Write(r.Context(), websocket.MessageText, []byte("ok"))
		_, _, _ = conn.Read(r.Context())
	})
	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	// Unauthenticated handshake is rejected before protocol upgrade.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, _, err := websocket.Dial(ctx, "ws://"+ts.Listener.Addr().String()+"/ws", nil); err == nil {
		t.Fatal("unauthenticated WebSocket handshake succeeded")
	}

	jar, _ := cookiejar.New(nil)
	client := ts.Client()
	client.Jar = jar
	loginReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatal(err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d", loginResp.StatusCode)
	}

	// Session cookie + foreign Origin must fail the library's origin check.
	crossOrigin := http.Header{}
	crossOrigin.Set("Origin", "https://evil.example")
	if _, _, err := websocket.Dial(ctx, "ws://"+ts.Listener.Addr().String()+"/ws", &websocket.DialOptions{
		HTTPClient: client,
		HTTPHeader: crossOrigin,
	}); err == nil {
		t.Fatal("cross-origin WebSocket handshake succeeded")
	}

	// Same-origin with the session cookie succeeds.
	sameOrigin := http.Header{}
	sameOrigin.Set("Origin", ts.URL)
	conn, _, err := websocket.Dial(ctx, "ws://"+ts.Listener.Addr().String()+"/ws", &websocket.DialOptions{
		HTTPClient: client,
		HTTPHeader: sameOrigin,
	})
	if err != nil {
		t.Fatalf("same-origin authenticated WebSocket failed: %v", err)
	}
	defer conn.CloseNow()
	msgCtx, msgCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer msgCancel()
	typ, data, err := conn.Read(msgCtx)
	if err != nil || typ != websocket.MessageText || string(data) != "ok" {
		t.Fatalf("unexpected WebSocket message type=%v data=%q err=%v", typ, data, err)
	}
}

func TestSessionAndLogoutShowInitialPasswordHint(t *testing.T) {
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	s := &Server{
		cfgMgr:  cfgMgr,
		authMgr: newAuthTestManager(t),
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()

	ts := httptest.NewServer(s.Handler())
	defer ts.Close()

	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := ts.Client()
	client.Jar = jar

	getSession := func() map[string]any {
		t.Helper()
		resp, err := client.Get(ts.URL + "/api/auth/session")
		if err != nil {
			t.Fatalf("GET /api/auth/session: %v", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("session status = %d, want 200", resp.StatusCode)
		}
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode session: %v", err)
		}
		return body
	}

	// Zero line configs: show_initial_password_hint must be true and never leak lines.
	sess := getSession()
	if authd, _ := sess["authenticated"].(bool); authd {
		t.Fatal("anonymous session reported as authenticated")
	}
	if show, ok := sess["show_initial_password_hint"].(bool); !ok || !show {
		t.Fatalf("show_initial_password_hint = %v (ok=%v), want true", sess["show_initial_password_hint"], ok)
	}
	if _, leaked := sess["lines"]; leaked {
		t.Fatal("session response leaks lines")
	}

	// Add 1 valid line config: hint must turn false.
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "SIM 1",
		ICCID:       "8944111111111111111",
		IMSI:        "234101234567890",
		IMEI:        "353912101234567",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "secret-password"}},
	}); err != nil {
		t.Fatalf("UpsertLine: %v", err)
	}

	sess = getSession()
	if show, ok := sess["show_initial_password_hint"].(bool); !ok || show {
		t.Fatalf("show_initial_password_hint after UpsertLine = %v (ok=%v), want false", sess["show_initial_password_hint"], ok)
	}

	// Login and logout must report show_initial_password_hint == false.
	loginReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/login",
		strings.NewReader(`{"username":"admin","password":"`+testAdminPassword+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	var loginBody struct {
		CSRFToken string `json:"csrf_token"`
	}
	if err := json.NewDecoder(loginResp.Body).Decode(&loginBody); err != nil {
		loginResp.Body.Close()
		t.Fatalf("decode login: %v", err)
	}
	loginResp.Body.Close()
	if loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login status = %d, want 200", loginResp.StatusCode)
	}

	logoutReq, err := http.NewRequest(http.MethodPost, ts.URL+"/api/auth/logout", nil)
	if err != nil {
		t.Fatal(err)
	}
	logoutReq.Header.Set(csrfHeaderName, loginBody.CSRFToken)
	logoutResp, err := client.Do(logoutReq)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	defer logoutResp.Body.Close()
	if logoutResp.StatusCode != http.StatusOK {
		t.Fatalf("logout status = %d, want 200", logoutResp.StatusCode)
	}
	var logoutBody map[string]any
	if err := json.NewDecoder(logoutResp.Body).Decode(&logoutBody); err != nil {
		t.Fatalf("decode logout: %v", err)
	}
	if okVal, _ := logoutBody["ok"].(bool); !okVal {
		t.Fatalf("logout ok = %v, want true", logoutBody["ok"])
	}
	if show, ok := logoutBody["show_initial_password_hint"].(bool); !ok || show {
		t.Fatalf("logout show_initial_password_hint = %v (ok=%v), want false", logoutBody["show_initial_password_hint"], ok)
	}

	// Deleting the only line config brings the count back to 0: hint turns true again.
	if !cfgMgr.DeleteLine("1") {
		t.Fatal("DeleteLine returned false")
	}
	sess = getSession()
	if show, ok := sess["show_initial_password_hint"].(bool); !ok || !show {
		t.Fatalf("show_initial_password_hint after DeleteLine = %v (ok=%v), want true", sess["show_initial_password_hint"], ok)
	}
}
