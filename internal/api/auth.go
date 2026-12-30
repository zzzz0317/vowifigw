package api

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"

	"github.com/zzzz0317/vowifigw/internal/auth"
	"github.com/zzzz0317/vowifigw/internal/config"
)

const (
	sessionCookieName      = "vowifigw_session"
	csrfHeaderName         = "X-CSRF-Token"
	maxLoginBodyBytes      = 4096
	maxCredentialBodyBytes = 8192
)

// tr returns the Simplified Chinese text when the console language is Chinese,
// otherwise the English default.
func (s *Server) tr(en, zh string) string {
	if s.currentLanguage() == "zh-CN" {
		return zh
	}
	return en
}

var publicManagementPaths = map[string]struct{}{
	"/api/auth/login":   {},
	"/api/auth/session": {},
	"/api/health":       {},
	"/api/rss":          {},
	"/api/rss.xml":      {},
	"/api/sms/send":     {},
}

// Handler wraps the management mux with authentication, session-bound CSRF
// verification, and baseline browser security headers. Public paths are
// limited to login/session bootstrap, liveness, and embedded static assets.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Cache-Control", "no-store")
		}

		cleaned := path.Clean(r.URL.Path)
		if _, public := publicManagementPaths[cleaned]; !public && requiresManagementAuth(cleaned) {
			if s.authMgr == nil {
				writeErr(w, http.StatusServiceUnavailable, "management authentication is not configured")
				return
			}
			session, ok := s.sessionForRequest(r)
			if !ok {
				writeErr(w, http.StatusUnauthorized, "authentication required")
				return
			}
			if isUnsafeMethod(r.Method) && !auth.ValidCSRF(session, r.Header.Get(csrfHeaderName)) {
				writeErr(w, http.StatusForbidden, "invalid CSRF token")
				return
			}
		}
		s.mux.ServeHTTP(w, r)
	})
}

func requiresManagementAuth(cleanedPath string) bool {
	return strings.HasPrefix(cleanedPath, "/api/") ||
		cleanedPath == "/ws" ||
		strings.HasPrefix(cleanedPath, "/ws/")
}

func isUnsafeMethod(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodOptions, http.MethodTrace:
		return false
	default:
		return true
	}
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "management authentication is not configured")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxLoginBodyBytes)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid login request")
		return
	}

	ip := remoteIP(r)
	if allowed, retry := s.authMgr.LoginAllowed(ip); !allowed {
		setRetryAfter(w, retry)
		writeErr(w, http.StatusTooManyRequests, "too many failed login attempts, try again later")
		return
	}

	if !s.authMgr.Authenticate(strings.TrimSpace(req.Username), req.Password) {
		blockedFor := s.authMgr.RecordLoginFailure(ip)
		if s.logger != nil {
			s.logger.Warn("management login failed", slog.String("remote_ip", ip))
		}
		if blockedFor > 0 {
			setRetryAfter(w, blockedFor)
		}
		writeErr(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	s.authMgr.RecordLoginSuccess(ip)

	// Rotate any session already presented by this browser on login.
	if cookie, err := r.Cookie(sessionCookieName); err == nil {
		s.authMgr.RevokeSession(cookie.Value)
		s.closeSessionWebSockets(cookie.Value)
	}
	session, token, err := s.authMgr.CreateSession()
	if err != nil {
		if s.logger != nil {
			s.logger.Error("create management session failed", slog.String("err", err.Error()))
		}
		writeErr(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	s.setSessionCookie(w, r, token, session.ExpiresAt)
	if s.logger != nil {
		s.logger.Info("management login succeeded", slog.String("remote_ip", ip))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"username":      session.Username,
		"csrf_token":    session.CSRFToken,
		"expires_at":    session.ExpiresAt,
		"language":      s.currentLanguage(),
	})
}

func (s *Server) handleSession(w http.ResponseWriter, r *http.Request) {
	session, ok := s.sessionForRequest(r)
	if !ok {
		writeJSON(w, http.StatusOK, map[string]any{
			"authenticated":              false,
			"language":                   s.currentLanguage(),
			"show_initial_password_hint": s.showInitialPasswordHint(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated":              true,
		"username":                   session.Username,
		"csrf_token":                 session.CSRFToken,
		"expires_at":                 session.ExpiresAt,
		"language":                   s.currentLanguage(),
		"show_initial_password_hint": s.showInitialPasswordHint(),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if s.authMgr != nil {
		if cookie, err := r.Cookie(sessionCookieName); err == nil {
			s.authMgr.RevokeSession(cookie.Value)
			s.closeSessionWebSockets(cookie.Value)
		}
	}
	s.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                         true,
		"show_initial_password_hint": s.showInitialPasswordHint(),
	})
}

// showInitialPasswordHint reports whether the login view should display the
// first-start bootstrap password hint (shown only when no SIM line configs
// have been created yet).
func (s *Server) showInitialPasswordHint() bool {
	if s.cfgMgr == nil {
		return false
	}
	return len(s.cfgMgr.Snapshot().Lines) == 0
}

// handleChangeCredentials updates the management username and/or password.
// The current session is retained, while every other management session is
// revoked immediately.
func (s *Server) handleChangeCredentials(w http.ResponseWriter, r *http.Request) {
	if s.authMgr == nil || s.cfgMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "management authentication is not configured")
		return
	}

	r.Body = http.MaxBytesReader(w, r.Body, maxCredentialBodyBytes)
	var req struct {
		CurrentPassword string `json:"current_password"`
		Username        string `json:"username"`
		NewPassword     string `json:"new_password"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid credential update request")
		return
	}

	if _, ok := s.sessionForRequest(r); !ok {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		writeErr(w, http.StatusUnauthorized, "authentication required")
		return
	}

	ip := remoteIP(r)
	if allowed, retry := s.authMgr.LoginAllowed(ip); !allowed {
		setRetryAfter(w, retry)
		writeErr(w, http.StatusTooManyRequests, s.tr(
			"too many credential change attempts, try again later",
			"密码验证尝试过于频繁，请稍后再试",
		))
		return
	}

	revoked, err := s.authMgr.ChangeCredentials(
		req.CurrentPassword,
		req.Username,
		req.NewPassword,
		cookie.Value,
		func(username, passwordHash string) error {
			s.cfgMgr.UpdateGlobal(func(c *config.Config) {
				c.Server.Auth.Username = username
				c.Server.Auth.PasswordHash = passwordHash
			})
			return s.cfgMgr.Save()
		},
	)
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidCurrentPassword):
			blockedFor := s.authMgr.RecordLoginFailure(ip)
			if s.logger != nil {
				s.logger.Warn("management credential change rejected: invalid current password",
					slog.String("remote_ip", ip))
			}
			if blockedFor > 0 {
				setRetryAfter(w, blockedFor)
			}
			writeErr(w, http.StatusForbidden, s.tr("current password is incorrect", "当前密码不正确"))
		case errors.Is(err, auth.ErrInvalidUsername):
			writeErr(w, http.StatusBadRequest, s.tr(
				"username cannot be empty, contain whitespace or control characters, or exceed 64 characters",
				"用户名不能为空、不能包含空白或控制字符，且最长 64 个字符",
			))
		case errors.Is(err, auth.ErrWeakPassword):
			writeErr(w, http.StatusBadRequest, s.tr(
				"new password must be at least 12 characters",
				"新密码至少需要 12 个字符",
			))
		case errors.Is(err, auth.ErrPasswordTooLong):
			writeErr(w, http.StatusBadRequest, s.tr("new password is too long", "新密码过长"))
		case errors.Is(err, auth.ErrPasswordUnchanged):
			writeErr(w, http.StatusBadRequest, s.tr(
				"new password must differ from the current password",
				"新密码不能与当前密码相同",
			))
		case errors.Is(err, auth.ErrNoCredentialChanges):
			writeErr(w, http.StatusBadRequest, s.tr("no changes to username or password", "未修改用户名或密码"))
		case errors.Is(err, auth.ErrCredentialsChanged):
			writeErr(w, http.StatusConflict, s.tr(
				"admin credentials were changed by another request; refresh and try again",
				"管理员凭据已被其他请求修改，请刷新后重试",
			))
		case errors.Is(err, auth.ErrExternallyManaged):
			writeErr(w, http.StatusConflict, s.tr(
				"admin credentials are managed by environment variables; update them and restart the service",
				"管理员凭据由环境变量管理，请修改环境变量后重启服务",
			))
		default:
			if s.logger != nil {
				s.logger.Error("persist management credentials failed", slog.String("err", err.Error()))
			}
			writeErr(w, http.StatusInternalServerError, s.tr(
				"failed to save admin credentials",
				"保存管理员凭据失败",
			))
		}
		return
	}

	s.authMgr.RecordLoginSuccess(ip)
	for _, token := range revoked {
		s.closeSessionWebSockets(token)
	}
	if s.logger != nil {
		s.logger.Info("management credentials updated",
			slog.String("remote_ip", ip),
			slog.String("username", s.authMgr.Username()),
			slog.Int("revoked_sessions", len(revoked)),
		)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"username": s.authMgr.Username(),
	})
}

func (s *Server) sessionForRequest(r *http.Request) (auth.Session, bool) {
	if s.authMgr == nil {
		return auth.Session{}, false
	}
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return auth.Session{}, false
	}
	return s.authMgr.LookupSession(cookie.Value)
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string, expires time.Time) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    token,
		Path:     "/",
		Expires:  expires,
		MaxAge:   int(time.Until(expires).Seconds()),
		HttpOnly: true,
		Secure:   s.secureCookies(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		Expires:  time.Unix(0, 0),
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   s.secureCookies(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) trackWebSocketSession(conn *websocket.Conn, r *http.Request) {
	cookie, err := r.Cookie(sessionCookieName)
	if err != nil || cookie.Value == "" {
		return
	}
	s.wsMu.Lock()
	if s.wsSessions == nil {
		s.wsSessions = make(map[*websocket.Conn]string)
	}
	s.wsSessions[conn] = cookie.Value
	s.wsMu.Unlock()
}

func (s *Server) untrackWebSocketSession(conn *websocket.Conn) {
	s.wsMu.Lock()
	delete(s.wsSessions, conn)
	s.wsMu.Unlock()
}

// closeWebSocketOnSessionExpiry closes an established WebSocket when its
// session expires, so a long-lived stream cannot outlive the authenticated
// session that authorized it. The returned function stops the timer.
func (s *Server) closeWebSocketOnSessionExpiry(conn *websocket.Conn, r *http.Request) func() {
	session, ok := s.sessionForRequest(r)
	if !ok {
		_ = conn.CloseNow()
		return func() {}
	}
	remaining := time.Until(session.ExpiresAt)
	if remaining <= 0 {
		_ = conn.CloseNow()
		return func() {}
	}
	timer := time.AfterFunc(remaining, func() {
		_ = conn.CloseNow()
	})
	return func() { timer.Stop() }
}

func (s *Server) closeSessionWebSockets(token string) {
	if token == "" {
		return
	}
	s.wsMu.Lock()
	conns := make([]*websocket.Conn, 0, 1)
	for conn, sessionToken := range s.wsSessions {
		if sessionToken == token {
			conns = append(conns, conn)
		}
	}
	s.wsMu.Unlock()
	for _, conn := range conns {
		_ = conn.CloseNow()
	}
}

func (s *Server) secureCookies(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if s.cfgMgr == nil {
		return false
	}
	return s.cfgMgr.Snapshot().Server.TLS.Enabled
}

func remoteIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err == nil && host != "" {
		return host
	}
	if host := strings.TrimSpace(r.RemoteAddr); host != "" {
		return host
	}
	return "unknown"
}

func setRetryAfter(w http.ResponseWriter, d time.Duration) {
	seconds := int(d / time.Second)
	if seconds < 1 {
		seconds = 1
	}
	w.Header().Set("Retry-After", strconv.Itoa(seconds))
}
