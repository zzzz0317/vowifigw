package api

import (
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/logging"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

func newCredentialTestServer(t *testing.T) *Server {
	t.Helper()
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	logHub := logging.NewHub("info", 50, io.Discard)
	return &Server{
		cfgMgr: cfgMgr,
		supMgr: supervisor.NewManager(t.Context(), cfgMgr, nil, logHub, nil),
		logHub: logHub,
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		mux:    http.NewServeMux(),
	}
}

func runJSONHandler(t *testing.T, handler http.HandlerFunc, method, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, "/", strings.NewReader(body))
	rec := httptest.NewRecorder()
	handler(rec, req)
	return rec
}

func TestLineAPIMasksAndPreservesCredentialPasswords(t *testing.T) {
	s := newCredentialTestServer(t)
	const (
		sipPassword    = "sip-secret-2026"
		webrtcPassword = "webrtc-secret-2026"
	)
	create := `{
		"id":"1","name":"Test","enabled":false,
		"iccid":"8944100000000000001","imsi":"234100000000001",
		"sip_accounts":[{"username":"alice","password":"` + sipPassword + `"}],
		"webrtc":{"enabled":true,"username":"webrtc-1","password":"` + webrtcPassword + `"}
	}`
	rec := runJSONHandler(t, s.handleUpsertLine, http.MethodPost, create)
	if rec.Code != http.StatusOK {
		t.Fatalf("create line status=%d body=%s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	if !strings.Contains(raw, `"password":"`+sipPassword+`"`) {
		t.Fatalf("line response lacks SIP password: %s", raw)
	}
	if strings.Contains(raw, webrtcPassword) {
		t.Fatalf("line response leaked WebRTC password: %s", raw)
	}
	if !strings.Contains(raw, `"has_password":true`) {
		t.Fatalf("line response lacks has_password flags: %s", raw)
	}

	rec = runJSONHandler(t, s.handleListLines, http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list lines status=%d body=%s", rec.Code, rec.Body.String())
	}
	raw = rec.Body.String()
	if !strings.Contains(raw, `"password":"`+sipPassword+`"`) {
		t.Fatalf("GET /api/lines lacks SIP password: %s", raw)
	}
	if strings.Contains(raw, webrtcPassword) {
		t.Fatalf("GET /api/lines leaked WebRTC password: %s", raw)
	}
	if !strings.Contains(raw, `"has_password":true`) {
		t.Fatalf("GET /api/lines lacks has_password flags: %s", raw)
	}

	// Blank passwords on an existing username must preserve the saved secrets.
	update := `{
		"id":"1","name":"Test updated","enabled":false,
		"iccid":"8944100000000000001","imsi":"234100000000001",
		"sip_accounts":[{"username":"alice","password":""}],
		"webrtc":{"enabled":true,"username":"webrtc-1","password":""}
	}`
	rec = runJSONHandler(t, s.handleUpsertLine, http.MethodPost, update)
	if rec.Code != http.StatusOK {
		t.Fatalf("update line status=%d body=%s", rec.Code, rec.Body.String())
	}
	snap := s.cfgMgr.Snapshot()
	if len(snap.Lines) != 1 || snap.Lines[0].SIPAccounts[0].Password != sipPassword {
		t.Fatalf("SIP password was not preserved: %+v", snap.Lines[0].SIPAccounts)
	}
	if snap.Lines[0].WebRTC.Password != webrtcPassword {
		t.Fatal("WebRTC password was not preserved")
	}

	// A renamed account has no matching saved password and must not be accepted
	// with an empty password.
	create = `{
		"id":"1","name":"Test updated","enabled":false,
		"iccid":"8944100000000000001","imsi":"234100000000001",
		"sip_accounts":[{"username":"bob","password":""}],
		"webrtc":{"enabled":true,"username":"webrtc-1","password":""}
	}`
	rec = runJSONHandler(t, s.handleUpsertLine, http.MethodPost, create)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("empty password for new username status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestSettingsAPIMasksPreservesAndClearsNotificationSecrets(t *testing.T) {
	s := newCredentialTestServer(t)
	const (
		webhookSecret   = "webhook-secret-2026"
		botToken        = "telegram-token-2026"
		telegramProxyPW = "telegram-proxy-secret-2026"
	)
	payload := `{"notifications":{
		"webhook":{"enabled":true,"url":"https://example.com/hook","secret":"` + webhookSecret + `","incoming_sms":true},
		"telegram":{
			"enabled":true,"bot_token":"` + botToken + `","chat_id":"12345","incoming_call":true,
			"api_url":"http://127.0.0.1:8081/base/",
			"proxy":{"enabled":true,"address":"127.0.0.1:1080","username":"tgproxy","password":"` + telegramProxyPW + `"}
		}
	}}`
	rec := runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("update settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	raw := rec.Body.String()
	if strings.Contains(raw, botToken) || strings.Contains(raw, telegramProxyPW) {
		t.Fatalf("settings response leaked a notification secret: %s", raw)
	}
	if !strings.Contains(raw, `"secret":"`+webhookSecret+`"`) {
		t.Fatalf("settings response missing webhook secret: %s", raw)
	}
	if !strings.Contains(raw, `"has_secret":true`) || !strings.Contains(raw, `"has_token":true`) {
		t.Fatalf("settings response lacks has_secret/has_token: %s", raw)
	}
	if !strings.Contains(raw, `"api_url":"http://127.0.0.1:8081/base"`) ||
		!strings.Contains(raw, `"proxy":{"enabled":true`) {
		t.Fatalf("settings response lacks Telegram API URL or proxy: %s", raw)
	}
	saved := s.cfgMgr.Snapshot().Notifications
	if saved.Webhook.Secret != webhookSecret || saved.Telegram.BotToken != botToken {
		t.Fatalf("notification secrets were not saved")
	}
	if saved.Telegram.Proxy.Password != telegramProxyPW || !saved.Telegram.Proxy.Enabled {
		t.Fatalf("Telegram proxy was not saved: %+v", saved.Telegram.Proxy)
	}
	// Omitted webhook secret and blank Telegram write-only fields keep saved values.
	preserve := `{"notifications":{
		"webhook":{"enabled":true,"url":"https://example.com/hook","incoming_sms":true},
		"telegram":{"enabled":true,"bot_token":"","chat_id":"12345","incoming_call":true,"api_url":"http://127.0.0.1:8081/base"}
	}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, preserve)
	if rec.Code != http.StatusOK {
		t.Fatalf("preserve settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved = s.cfgMgr.Snapshot().Notifications
	if saved.Webhook.Secret != webhookSecret || saved.Telegram.BotToken != botToken {
		t.Fatalf("omitted/blank notification fields did not preserve saved secrets")
	}
	if saved.Telegram.Proxy.Password != telegramProxyPW || saved.Telegram.Proxy.Username != "tgproxy" {
		t.Fatalf("omitted Telegram proxy fields did not preserve saved proxy: %+v", saved.Telegram.Proxy)
	}
	clearPayload := `{"notifications":{
		"webhook":{"enabled":true,"url":"https://example.com/hook","clear_secret":true,"incoming_sms":true},
		"telegram":{
			"enabled":true,"clear_token":true,"chat_id":"12345","incoming_call":true,
			"api_url":"http://127.0.0.1:8081/base",
			"proxy":{"enabled":true,"address":"127.0.0.1:1080","username":"tgproxy"},
			"clear_proxy_password":true
		}
	}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, clearPayload)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved = s.cfgMgr.Snapshot().Notifications
	if saved.Webhook.Secret != "" || saved.Telegram.BotToken != "" {
		t.Fatalf("clear flags did not clear notification secrets")
	}
	// Sending explicit empty string for webhook.secret clears it too.
	s.cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Webhook.Secret = webhookSecret
	})
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, `{"notifications":{"webhook":{"secret":""}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("empty webhook secret status=%d body=%s", rec.Code, rec.Body.String())
	}
	if got := s.cfgMgr.Snapshot().Notifications.Webhook.Secret; got != "" {
		t.Fatalf("explicit empty webhook secret did not clear saved secret: %q", got)
	}
	if saved.Telegram.Proxy.Password != "" || saved.Telegram.Proxy.Username != "tgproxy" {
		t.Fatalf("clear_proxy_password did not clear the Telegram proxy password: %+v", saved.Telegram.Proxy)
	}
	var decoded struct {
		Settings struct {
			Notifications config.NotificationsConfig `json:"notifications"`
		} `json:"settings"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Settings.Notifications.Webhook.HasSecret || decoded.Settings.Notifications.Telegram.HasToken ||
		decoded.Settings.Notifications.Telegram.Proxy.HasPassword {
		t.Fatalf("cleared settings still report secrets: %+v", decoded.Settings.Notifications)
	}

	invalid := `{"notifications":{"telegram":{"api_url":"ftp://invalid.example.com"}}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, invalid)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid Telegram API URL status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Update and preserve Telegram disconnect alert settings, and reject negative interval.
	updateAlert := `{"notifications":{"telegram":{"enabled":true,"chat_id":"12345","disconnect_alert":false,"alert_repeat_interval_sec":900}}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, updateAlert)
	if rec.Code != http.StatusOK {
		t.Fatalf("update alert settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	tg := s.cfgMgr.Snapshot().Notifications.Telegram
	if tg.DisconnectAlert || tg.AlertRepeatIntervalSec != 900 {
		t.Fatalf("unexpected updated alert settings: disconnect_alert=%v repeat=%d", tg.DisconnectAlert, tg.AlertRepeatIntervalSec)
	}

	omitAlert := `{"notifications":{"telegram":{"enabled":true,"chat_id":"12345"}}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, omitAlert)
	if rec.Code != http.StatusOK {
		t.Fatalf("omit alert settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	tg = s.cfgMgr.Snapshot().Notifications.Telegram
	if tg.DisconnectAlert || tg.AlertRepeatIntervalSec != 900 {
		t.Fatalf("omitted alert settings were not preserved: disconnect_alert=%v repeat=%d", tg.DisconnectAlert, tg.AlertRepeatIntervalSec)
	}

	negAlert := `{"notifications":{"telegram":{"alert_repeat_interval_sec":-1}}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, negAlert)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("negative alert interval status=%d body=%s", rec.Code, rec.Body.String())
	}
}

func TestLineAPIMasksPreservesAndClearsLineTelegramToken(t *testing.T) {
	s := newCredentialTestServer(t)
	const lineToken = "line-tg-secret-2026"

	create := `{
		"id":"1","name":"TG Line","enabled":false,
		"iccid":"8944100000000000001","imsi":"234100000000001",
		"sip_accounts":[{"username":"alice","password":"sip-password-1"}],
		"notifications":{
			"telegram":{
				"push_mode":"both",
				"alert_mode":"custom",
				"bot_token":"` + lineToken + `",
				"chat_id":"100200"
			}
		}
	}`
	rec := runJSONHandler(t, s.handleUpsertLine, http.MethodPost, create)
	if rec.Code != http.StatusOK {
		t.Fatalf("create line status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), lineToken) {
		t.Fatalf("POST /api/lines leaked line telegram token: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"has_token":true`) ||
		!strings.Contains(rec.Body.String(), `"push_mode":"both"`) ||
		!strings.Contains(rec.Body.String(), `"alert_mode":"custom"`) {
		t.Fatalf("POST /api/lines missing expected telegram fields: %s", rec.Body.String())
	}

	rec = runJSONHandler(t, s.handleListLines, http.MethodGet, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("list lines status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), lineToken) {
		t.Fatalf("GET /api/lines leaked line telegram token: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"has_token":true`) {
		t.Fatalf("GET /api/lines missing has_token=true: %s", rec.Body.String())
	}

	// Blank bot_token preserves the saved per-line token.
	preserve := `{
		"id":"1","name":"TG Line","enabled":false,
		"iccid":"8944100000000000001","imsi":"234100000000001",
		"sip_accounts":[{"username":"alice","password":""}],
		"notifications":{
			"telegram":{
				"push_mode":"custom",
				"alert_mode":"both",
				"bot_token":"",
				"clear_token":false,
				"chat_id":"100201"
			}
		}
	}`
	rec = runJSONHandler(t, s.handleUpsertLine, http.MethodPost, preserve)
	if rec.Code != http.StatusOK {
		t.Fatalf("preserve line status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved, ok := s.cfgMgr.GetLine("1")
	if !ok || saved.Notifications.Telegram.BotToken != lineToken || !saved.Notifications.Telegram.HasToken {
		t.Fatalf("blank bot_token did not preserve saved token: %+v", saved.Notifications.Telegram)
	}

	// clear_token=true removes the saved per-line token and reports has_token=false.
	clearBody := `{
		"id":"1","name":"TG Line","enabled":false,
		"iccid":"8944100000000000001","imsi":"234100000000001",
		"sip_accounts":[{"username":"alice","password":""}],
		"notifications":{
			"telegram":{
				"push_mode":"global",
				"alert_mode":"global",
				"bot_token":"",
				"clear_token":true,
				"chat_id":""
			}
		}
	}`
	rec = runJSONHandler(t, s.handleUpsertLine, http.MethodPost, clearBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear line token status=%d body=%s", rec.Code, rec.Body.String())
	}
	saved, ok = s.cfgMgr.GetLine("1")
	if !ok || saved.Notifications.Telegram.BotToken != "" || saved.Notifications.Telegram.HasToken {
		t.Fatalf("clear_token did not clear saved token: %+v", saved.Notifications.Telegram)
	}
	if !strings.Contains(rec.Body.String(), `"has_token":false`) {
		t.Fatalf("cleared response did not report has_token=false: %s", rec.Body.String())
	}
}

func TestSettingsAndLineAPISMTPSecretsValidationAndAntiExfil(t *testing.T) {
	s := newCredentialTestServer(t)
	const (
		smtpPass      = "smtp-secret-2026"
		smtpProxyPass = "smtp-proxy-secret-2026"
	)

	// Save valid global SMTP settings.
	payload := `{"notifications":{"smtp":{
		"enabled":true,"host":"smtp.example.com","port":465,"encryption":"tls",
		"username":"bot@example.com","password":"` + smtpPass + `",
		"from":"VoWiFiGW <bot@example.com>","to":"alerts@example.com",
		"disconnect_alert":true,"alert_repeat_interval_sec":600,
		"proxy":{"enabled":true,"address":"127.0.0.1:1080","username":"smtpproxy","password":"` + smtpProxyPass + `"}
	}}}`
	rec := runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, payload)
	if rec.Code != http.StatusOK {
		t.Fatalf("save SMTP settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), smtpPass) || strings.Contains(rec.Body.String(), smtpProxyPass) {
		t.Fatalf("SMTP settings response leaked secret: %s", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"has_password":true`) {
		t.Fatalf("SMTP settings response lacks has_password=true: %s", rec.Body.String())
	}

	// Omitted/blank updates preserve secrets and other fields.
	preserve := `{"notifications":{"smtp":{"to":"alerts2@example.com","password":""}}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, preserve)
	if rec.Code != http.StatusOK {
		t.Fatalf("preserve SMTP settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	sm := s.cfgMgr.Snapshot().Notifications.SMTP
	if sm.Password != smtpPass || sm.Proxy.Password != smtpProxyPass || sm.To != "alerts2@example.com" || sm.AlertRepeatIntervalSec != 600 {
		t.Fatalf("SMTP preserve failed: %+v", sm)
	}

	// Validation errors return 400.
	for _, bad := range []string{
		`{"notifications":{"smtp":{"port":70000}}}`,
		`{"notifications":{"smtp":{"encryption":"rot13"}}}`,
		`{"notifications":{"smtp":{"host":"smtp.example.com:587"}}}`,
		`{"notifications":{"smtp":{"from":"not-an-email"}}}`,
		`{"notifications":{"smtp":{"to":"bad-recipient"}}}`,
		`{"notifications":{"smtp":{"alert_repeat_interval_sec":-1}}}`,
		`{"notifications":{"smtp":{"enabled":true,"host":""}}}`,
	} {
		rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, bad)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad SMTP payload %s status=%d body=%s, want 400", bad, rec.Code, rec.Body.String())
		}
	}

	// Anti-exfiltration: /api/smtp/test MUST NOT reuse saved password when host/port/encryption/username differ.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	wireAuthCh := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "220 mock\r\n")
		buf := make([]byte, 4096)
		var all strings.Builder
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				chunk := string(buf[:n])
				all.WriteString(chunk)
				upper := strings.ToUpper(chunk)
				switch {
				case strings.HasPrefix(upper, "EHLO"):
					_, _ = io.WriteString(conn, "250-mock\r\n250 AUTH PLAIN\r\n")
				case strings.HasPrefix(upper, "AUTH PLAIN"):
					wireAuthCh <- chunk
					_, _ = io.WriteString(conn, "535 auth rejected\r\n")
					return
				case strings.HasPrefix(upper, "QUIT"):
					_, _ = io.WriteString(conn, "221 bye\r\n")
					return
				default:
					_, _ = io.WriteString(conn, "250 OK\r\n")
				}
			}
			if err != nil {
				return
			}
		}
	}()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	testMismatch := `{"host":"127.0.0.1","port":` + portStr + `,"encryption":"none","username":"bot@example.com","from":"bot@example.com","to":"x@example.com"}`
	rec = runJSONHandler(t, s.handleTestSMTP, http.MethodPost, testMismatch)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":false`) {
		t.Fatalf("expected ok:false on mismatched test SMTP, got status=%d body=%s", rec.Code, rec.Body.String())
	}
	select {
	case rawAuth := <-wireAuthCh:
		// base64("\x00bot@example.com\x00smtp-secret-2026") = "AGJvdEBleGFtcGxlLmNvbQBzbXRwLXNlY3JldC0yMDI2"
		if strings.Contains(rawAuth, "AGJvdEBleGFtcGxlLmNvbQBzbXRwLXNlY3JldC0yMDI2") || strings.Contains(rawAuth, smtpPass) {
			t.Fatalf("anti-exfiltration failed: saved SMTP password sent to mismatched host: %q", rawAuth)
		}
	default:
		t.Fatal("mock SMTP server did not receive AUTH PLAIN line")
	}
	testMissingTo := `{"host":"smtp.example.com","port":587,"encryption":"starttls","username":"bot@example.com","from":"bot@example.com","to":""}`
	rec = runJSONHandler(t, s.handleTestSMTP, http.MethodPost, testMissingTo)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"ok":false`) {
		t.Fatalf("expected ok:false on empty test recipient, got status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Clear passwords via clear_password / clear_proxy_password.
	clearPayload := `{"notifications":{"smtp":{"clear_password":true,"clear_proxy_password":true}}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, clearPayload)
	if rec.Code != http.StatusOK {
		t.Fatalf("clear SMTP secrets status=%d body=%s", rec.Code, rec.Body.String())
	}
	sm = s.cfgMgr.Snapshot().Notifications.SMTP
	if sm.Password != "" || sm.Proxy.Password != "" || sm.HasPassword || sm.Proxy.HasPassword {
		t.Fatalf("clear flags did not clear SMTP secrets: %+v", sm)
	}

	// Line API validates notifications.smtp.to.
	badLine := `{
		"id":"1","name":"SMTP Line","enabled":false,
		"iccid":"8944100000000000001","imsi":"234101000000001",
		"sip_accounts":[{"username":"alice","password":"pw1"}],
		"notifications":{"smtp":{"push_mode":"custom","alert_mode":"both","to":"not-email"}}
	}`
	rec = runJSONHandler(t, s.handleUpsertLine, http.MethodPost, badLine)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("invalid line smtp.to status=%d body=%s, want 400", rec.Code, rec.Body.String())
	}
	goodLine := `{
		"id":"1","name":"SMTP Line","enabled":false,
		"iccid":"8944100000000000001","imsi":"234101000000001",
		"sip_accounts":[{"username":"alice","password":"pw1"}],
		"notifications":{"smtp":{"push_mode":"custom","alert_mode":"both","to":"line@example.com"}}
	}`
	rec = runJSONHandler(t, s.handleUpsertLine, http.MethodPost, goodLine)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid line smtp.to status=%d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), `"to":"line@example.com"`) {
		t.Fatalf("line response missing smtp.to: %s", rec.Body.String())
	}
}

func TestSettingsAPIAlertNoiseConfigValidationAndPreservation(t *testing.T) {
	s := newCredentialTestServer(t)

	update := `{"notifications":{
		"telegram":{
			"enabled":true,"chat_id":"123",
			"alert_noise_mode":"recovery_only","alert_noise_grace_sec":45,"alert_noise_silent":true
		},
		"smtp":{
			"alert_noise_mode":"suppress","alert_noise_grace_sec":90
		}
	}}`
	rec := runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, update)
	if rec.Code != http.StatusOK {
		t.Fatalf("update noise settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	tg := s.cfgMgr.Snapshot().Notifications.Telegram
	sm := s.cfgMgr.Snapshot().Notifications.SMTP
	if tg.AlertNoiseMode != config.AlertNoiseModeRecoveryOnly || tg.AlertNoiseGraceSec != 45 || !tg.AlertNoiseSilent {
		t.Fatalf("unexpected Telegram noise settings: %+v", tg)
	}
	if sm.AlertNoiseMode != config.AlertNoiseModeSuppress || sm.AlertNoiseGraceSec != 90 {
		t.Fatalf("unexpected SMTP noise settings: %+v", sm)
	}
	raw := rec.Body.String()
	for _, want := range []string{
		`"alert_noise_mode":"recovery_only"`,
		`"alert_noise_grace_sec":45`,
		`"alert_noise_silent":true`,
		`"alert_noise_mode":"suppress"`,
		`"alert_noise_grace_sec":90`,
	} {
		if !strings.Contains(raw, want) {
			t.Fatalf("settings response missing %s: %s", want, raw)
		}
	}

	// Omitted fields must preserve saved noise settings.
	omit := `{"notifications":{"telegram":{"enabled":true,"chat_id":"123"},"smtp":{"to":"x@example.com"}}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, omit)
	if rec.Code != http.StatusOK {
		t.Fatalf("omit noise settings status=%d body=%s", rec.Code, rec.Body.String())
	}
	tg = s.cfgMgr.Snapshot().Notifications.Telegram
	sm = s.cfgMgr.Snapshot().Notifications.SMTP
	if tg.AlertNoiseMode != config.AlertNoiseModeRecoveryOnly || tg.AlertNoiseGraceSec != 45 || !tg.AlertNoiseSilent {
		t.Fatalf("omitted Telegram noise settings not preserved: %+v", tg)
	}
	if sm.AlertNoiseMode != config.AlertNoiseModeSuppress || sm.AlertNoiseGraceSec != 90 {
		t.Fatalf("omitted SMTP noise settings not preserved: %+v", sm)
	}

	for _, bad := range []string{
		`{"notifications":{"telegram":{"alert_noise_mode":"bogus"}}}`,
		`{"notifications":{"telegram":{"alert_noise_grace_sec":-1}}}`,
		`{"notifications":{"telegram":{"alert_noise_grace_sec":0}}}`,
		`{"notifications":{"smtp":{"alert_noise_mode":"bogus"}}}`,
		`{"notifications":{"smtp":{"alert_noise_grace_sec":-5}}}`,
		`{"notifications":{"smtp":{"alert_noise_grace_sec":0}}}`,
	} {
		rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, bad)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("bad noise payload %s status=%d body=%s, want 400", bad, rec.Code, rec.Body.String())
		}
	}

	minOK := `{"notifications":{"telegram":{"alert_noise_grace_sec":1},"smtp":{"alert_noise_grace_sec":1}}}`
	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, minOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("minimum 1s noise payload status=%d body=%s, want 200", rec.Code, rec.Body.String())
	}
}
