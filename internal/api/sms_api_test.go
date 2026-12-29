package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/auth"
	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/ims"
	"github.com/zzzz0317/vowifigw/internal/logging"
	"github.com/zzzz0317/vowifigw/internal/store"
)

func newSMSAPITestServer(t *testing.T) (*Server, *config.Manager) {
	t.Helper()
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	hash, err := auth.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	authMgr, err := auth.NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	logHub := logging.NewHub("error", 50, io.Discard)
	imsCoord := ims.NewCoordinator(cfgMgr, logHub, nil, nil, nil)
	s := &Server{
		cfgMgr:   cfgMgr,
		imsCoord: imsCoord,
		logHub:   logHub,
		logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
		authMgr:  authMgr,
		mux:      http.NewServeMux(),
	}
	s.registerRoutes()
	return s, cfgMgr
}

func TestExternalSendSMSAPI(t *testing.T) {
	s, cfgMgr := newSMSAPITestServer(t)
	handler := s.Handler()

	doReq := func(method, target, authHdr, body string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, target, strings.NewReader(body))
		if authHdr != "" {
			req.Header.Set("Authorization", authHdr)
		}
		req.Header.Set("Content-Type", "application/json")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// Disabled API returns 404 even without browser session cookie.
	rec := doReq(http.MethodPost, "/api/sms/send", "Bearer tok-123", `{"imsi":"234101234567890","to":"+447700900123","body":"hi"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled SMS API status = %d, want 404", rec.Code)
	}

	// Settings API validation.
	for _, bad := range []string{
		`{"notifications":{"sms_api":{"enabled":true,"token":""}}}`,
		`{"notifications":{"sms_api":{"enabled":true,"token":"bad token"}}}`,
		`{"notifications":{"sms_api":{"enabled":false,"token":"bad\ntoken"}}}`,
	} {
		r := runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, bad)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("PUT settings %s status = %d body=%s, want 400", bad, r.Code, r.Body.String())
		}
	}

	// Valid settings update & partial update preservation.
	r := runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, `{"notifications":{"sms_api":{"enabled":true,"token":"api-secret-2026"}}}`)
	if r.Code != http.StatusOK {
		t.Fatalf("enable SMS API status = %d body=%s", r.Code, r.Body.String())
	}
	r = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, `{"notifications":{"sms_api":{"enabled":true}}}`)
	if r.Code != http.StatusOK {
		t.Fatalf("partial SMS API update status = %d body=%s", r.Code, r.Body.String())
	}
	if got := cfgMgr.Snapshot().Notifications.SMSAPI.Token; got != "api-secret-2026" {
		t.Fatalf("partial update did not preserve token: %q", got)
	}

	// Missing, wrong, Basic, or query-param token returns 401 with WWW-Authenticate: Bearer.
	for _, tc := range []struct {
		target string
		auth   string
	}{
		{"/api/sms/send", ""},
		{"/api/sms/send", "Bearer wrong-token"},
		{"/api/sms/send", "Basic YWRtaW46c2VjcmV0"},
		{"/api/sms/send?token=api-secret-2026", ""},
	} {
		rec = doReq(http.MethodPost, tc.target, tc.auth, `{"imsi":"234101234567890","to":"+447700900123","body":"hi"}`)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("POST %s auth=%q status = %d, want 401", tc.target, tc.auth, rec.Code)
		}
		if rec.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Fatalf("missing WWW-Authenticate: Bearer header")
		}
	}

	// GET returns 405 Method Not Allowed.
	rec = doReq(http.MethodGet, "/api/sms/send", "Bearer api-secret-2026", "")
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET /api/sms/send status = %d, want 405", rec.Code)
	}

	// Seed a disabled line and an enabled line sharing the same IMSI? No: distinct IMSIs.
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "UK Line",
		Enabled:     true,
		IMSI:        "234101234567890",
		SMSC:        "+447802000332",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "secret-password-1"}},
	}); err != nil {
		t.Fatal(err)
	}

	// Invalid JSON / unknown field / trailing tokens / field validations -> 400.
	longBody := strings.Repeat("中", maxExternalSMSRunes+1)
	for _, body := range []string{
		`{bad`,
		`{"imsi":"234101234567890","to":"+447700900123","body":"hi","extra":1}`,
		`{"imsi":"234101234567890","to":"+447700900123","body":"hi"}{"x":1}`,
		`{"imsi":"abc","to":"+447700900123","body":"hi"}`,
		`{"imsi":"12345","to":"+447700900123","body":"hi"}`,
		`{"imsi":"234101234567890","to":"invalid!","body":"hi"}`,
		`{"imsi":"234101234567890","to":"+447700900123","body":"   "}`,
		`{"imsi":"234101234567890","to":"+447700900123","body":"` + longBody + `"}`,
	} {
		rec = doReq(http.MethodPost, "/api/sms/send", "Bearer api-secret-2026", body)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("POST invalid body status = %d body=%s, want 400", rec.Code, rec.Body.String())
		}
	}

	// Unknown IMSI returns 404.
	rec = doReq(http.MethodPost, "/api/sms/send", "Bearer api-secret-2026", `{"imsi":"234109999999999","to":"+447700900123","body":"hi"}`)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("unknown IMSI status = %d body=%s, want 404", rec.Code, rec.Body.String())
	}

	// Matching line not registered in real ims.Coordinator returns 409 Conflict.
	rec = doReq(http.MethodPost, "/api/sms/send", "Bearer api-secret-2026", `{"imsi":"234101234567890","to":"+447700900123","body":"hi"}`)
	if rec.Code != http.StatusConflict {
		t.Fatalf("unregistered line status = %d body=%s, want 409", rec.Code, rec.Body.String())
	}

	// Carrier failure after persistence (rec.ID > 0) returns 502 Bad Gateway.
	s.smsSendFn = func(_ context.Context, lineID, to, body string) (store.MessageRecord, error) {
		return store.MessageRecord{ID: 7, LineID: lineID, Peer: to, Body: body, Status: "failed", Error: "SIP 503"}, errors.New("MO SMS rejected: SIP 503")
	}
	rec = doReq(http.MethodPost, "/api/sms/send", "Bearer api-secret-2026", `{"imsi":"234101234567890","to":"+447700900123","body":"hi"}`)
	if rec.Code != http.StatusBadGateway {
		t.Fatalf("carrier rejection status = %d body=%s, want 502", rec.Code, rec.Body.String())
	}

	// Successful send passes exact (lineID, to, body) and returns 200 JSON.
	var gotLine, gotTo, gotBody string
	s.smsSendFn = func(_ context.Context, lineID, to, body string) (store.MessageRecord, error) {
		gotLine, gotTo, gotBody = lineID, to, body
		return store.MessageRecord{
			ID:         42,
			LineID:     lineID,
			IMSI:       "234101234567890",
			Direction:  "out",
			Peer:       to,
			Body:       body,
			Status:     "sent",
			PartsTotal: 1,
		}, nil
	}
	rec = doReq(http.MethodPost, "/api/sms/send", "bearer api-secret-2026", `{"imsi":"234101234567890","to":"+447700900123","body":"  hello world  "}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("success status = %d body=%s, want 200", rec.Code, rec.Body.String())
	}
	if gotLine != "1" || gotTo != "+447700900123" || gotBody != "  hello world  " {
		t.Fatalf("sender received (%q, %q, %q)", gotLine, gotTo, gotBody)
	}
	var resp struct {
		OK      bool                `json:"ok"`
		LineID  string              `json:"line_id"`
		IMSI    string              `json:"imsi"`
		Message store.MessageRecord `json:"message"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	if !resp.OK || resp.LineID != "1" || resp.IMSI != "234101234567890" || resp.Message.ID != 42 || resp.Message.Status != "sent" {
		t.Fatalf("unexpected success payload: %+v", resp)
	}
}
