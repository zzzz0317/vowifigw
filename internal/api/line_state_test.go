package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/logging"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

func waitForLinePhase(t *testing.T, supMgr *supervisor.Manager, lineID string, want supervisor.LinePhase) supervisor.LineStatus {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	var last supervisor.LineStatus
	for time.Now().Before(deadline) {
		for _, st := range supMgr.ListStatuses() {
			if st.LineID == lineID {
				last = st
				if st.Phase == want {
					return st
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for line %s to reach phase %s (last=%+v)", lineID, want, last)
	return supervisor.LineStatus{}
}

func getLineStatus(supMgr *supervisor.Manager, lineID string) (supervisor.LineStatus, bool) {
	for _, st := range supMgr.ListStatuses() {
		if st.LineID == lineID {
			return st, true
		}
	}
	return supervisor.LineStatus{}, false
}

func TestStopAndStartLinePersistEnabledAcrossRestart(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	logHub := logging.NewHub("error", 50, io.Discard)
	supMgr := supervisor.NewManager(t.Context(), cfgMgr, nil, logHub, nil)
	t.Cleanup(supMgr.ShutdownAll)

	s := &Server{
		cfgMgr: cfgMgr,
		supMgr: supMgr,
		logHub: logHub,
		mux:    http.NewServeMux(),
	}
	s.registerRoutes()

	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "Line One",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101000000001",
		PIN:         "1234",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "pw1"}},
	}); err != nil {
		t.Fatalf("upsert line 1: %v", err)
	}
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "2",
		Name:        "Line Two",
		Enabled:     true,
		ICCID:       "8944100000000000002",
		IMSI:        "234101000000002",
		SIPAccounts: []config.SIPAccount{{Username: "sim2", Password: "pw2"}},
	}); err != nil {
		t.Fatalf("upsert line 2: %v", err)
	}

	supMgr.StartAllEnabled()
	waitForLinePhase(t, supMgr, "1", supervisor.PhaseNoCard)
	waitForLinePhase(t, supMgr, "2", supervisor.PhaseNoCard)

	// Stop line 1 via HTTP API.
	stopReq := httptest.NewRequest(http.MethodPost, "/api/lines/1/stop", nil)
	stopRec := httptest.NewRecorder()
	s.mux.ServeHTTP(stopRec, stopReq)
	if stopRec.Code != http.StatusOK {
		t.Fatalf("POST /api/lines/1/stop status=%d body=%s", stopRec.Code, stopRec.Body.String())
	}

	if st1, ok := getLineStatus(supMgr, "1"); !ok || st1.Phase != supervisor.PhaseStopped {
		t.Fatalf("line 1 status after stop = %+v (ok=%v), want STOPPED", st1, ok)
	}
	if st2, ok := getLineStatus(supMgr, "2"); !ok || st2.Phase != supervisor.PhaseNoCard {
		t.Fatalf("line 2 status after stopping line 1 = %+v (ok=%v), want NO_CARD", st2, ok)
	}
	l1, ok := cfgMgr.GetLine("1")
	if !ok || l1.Enabled || l1.PIN != "1234" || len(l1.SIPAccounts) != 1 || l1.SIPAccounts[0].Password != "pw1" {
		t.Fatalf("line 1 config after stop = %+v (ok=%v), want enabled=false with PIN and SIP password preserved", l1, ok)
	}

	// Simulate service restart: shut down all workers and reload config from disk.
	supMgr.ShutdownAll()
	cfgMgr2, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("reload config from disk: %v", err)
	}
	l1Disk, ok := cfgMgr2.GetLine("1")
	if !ok || l1Disk.Enabled || l1Disk.PIN != "1234" || len(l1Disk.SIPAccounts) != 1 || l1Disk.SIPAccounts[0].Password != "pw1" {
		t.Fatalf("reloaded line 1 config = %+v (ok=%v), want enabled=false with PIN and SIP password preserved", l1Disk, ok)
	}
	l2Disk, ok := cfgMgr2.GetLine("2")
	if !ok || !l2Disk.Enabled {
		t.Fatalf("reloaded line 2 config = %+v (ok=%v), want enabled=true", l2Disk, ok)
	}

	supMgr2 := supervisor.NewManager(t.Context(), cfgMgr2, nil, logHub, nil)
	t.Cleanup(supMgr2.ShutdownAll)
	s2 := &Server{
		cfgMgr: cfgMgr2,
		supMgr: supMgr2,
		logHub: logHub,
		mux:    http.NewServeMux(),
	}
	s2.registerRoutes()

	supMgr2.StartAllEnabled()
	waitForLinePhase(t, supMgr2, "2", supervisor.PhaseNoCard)
	if st1, ok := getLineStatus(supMgr2, "1"); !ok || st1.Phase != supervisor.PhaseStopped {
		t.Fatalf("line 1 status after restart = %+v (ok=%v), want STOPPED", st1, ok)
	}

	// Editing stopped line 1 with enabled=false & auto_start=false must keep it stopped and update Name.
	editBody := `{"id":"1","name":"Line One Edited","enabled":false,"auto_start":false,"iccid":"8944100000000000001","imsi":"234101000000001","sip_accounts":[{"username":"sim1","password":""}]}`
	editReq := httptest.NewRequest(http.MethodPost, "/api/lines", strings.NewReader(editBody))
	editRec := httptest.NewRecorder()
	s2.mux.ServeHTTP(editRec, editReq)
	if editRec.Code != http.StatusOK {
		t.Fatalf("POST /api/lines edit status=%d body=%s", editRec.Code, editRec.Body.String())
	}
	l1Edited, _ := cfgMgr2.GetLine("1")
	if l1Edited.Enabled {
		t.Fatalf("editing stopped line re-enabled it: %+v", l1Edited)
	}
	st1Edited, ok := getLineStatus(supMgr2, "1")
	if !ok || st1Edited.Phase != supervisor.PhaseStopped || st1Edited.Name != "Line One Edited" {
		t.Fatalf("edited stopped line status = %+v (ok=%v), want STOPPED with updated name", st1Edited, ok)
	}

	// Explicitly start line 1 via HTTP API and verify enabled=true persists.
	startReq := httptest.NewRequest(http.MethodPost, "/api/lines/1/start", nil)
	startRec := httptest.NewRecorder()
	s2.mux.ServeHTTP(startRec, startReq)
	if startRec.Code != http.StatusOK {
		t.Fatalf("POST /api/lines/1/start status=%d body=%s", startRec.Code, startRec.Body.String())
	}
	waitForLinePhase(t, supMgr2, "1", supervisor.PhaseNoCard)

	cfgMgr3, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("reload config after start: %v", err)
	}
	l1Restarted, ok := cfgMgr3.GetLine("1")
	if !ok || !l1Restarted.Enabled {
		t.Fatalf("reloaded line 1 after start = %+v (ok=%v), want enabled=true", l1Restarted, ok)
	}

	// Unknown line IDs must return 404.
	for _, path := range []string{"/api/lines/999/stop", "/api/lines/999/start"} {
		req := httptest.NewRequest(http.MethodPost, path, nil)
		rec := httptest.NewRecorder()
		s2.mux.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("POST %s status=%d body=%s, want 404", path, rec.Code, rec.Body.String())
		}
	}
}

func TestUpsertLineAPIRejectsEmptyICCIDOrIMSI(t *testing.T) {
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	cfgMgr, err := config.LoadOrInit(cfgPath)
	if err != nil {
		t.Fatalf("LoadOrInit: %v", err)
	}
	logHub := logging.NewHub("error", 50, io.Discard)
	supMgr := supervisor.NewManager(t.Context(), cfgMgr, nil, logHub, nil)
	t.Cleanup(supMgr.ShutdownAll)

	s := &Server{
		cfgMgr: cfgMgr,
		supMgr: supMgr,
		logHub: logHub,
		mux:    http.NewServeMux(),
	}
	s.registerRoutes()

	payloads := []struct {
		name string
		body string
	}{
		{
			name: "both empty",
			body: `{"name":"Empty","enabled":true,"auto_start":true,"iccid":"","imsi":"","sip_accounts":[{"username":"sim1","password":"pw1"}]}`,
		},
		{
			name: "empty iccid",
			body: `{"name":"No ICCID","enabled":true,"auto_start":true,"iccid":"   ","imsi":"234101000000001","sip_accounts":[{"username":"sim1","password":"pw1"}]}`,
		},
		{
			name: "empty imsi",
			body: `{"name":"No IMSI","enabled":true,"auto_start":true,"iccid":"8944100000000000001","imsi":"   ","sip_accounts":[{"username":"sim1","password":"pw1"}]}`,
		},
	}

	for _, lang := range []string{"en", "zh-CN"} {
		cfgMgr.UpdateGlobal(func(c *config.Config) {
			c.Language = lang
		})
		for _, tc := range payloads {
			t.Run(lang+"/"+tc.name, func(t *testing.T) {
				req := httptest.NewRequest(http.MethodPost, "/api/lines", strings.NewReader(tc.body))
				rec := httptest.NewRecorder()
				s.mux.ServeHTTP(rec, req)
				if rec.Code != http.StatusBadRequest {
					t.Fatalf("status=%d body=%s, want 400", rec.Code, rec.Body.String())
				}
				var resp struct {
					OK    bool   `json:"ok"`
					Error string `json:"error"`
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
					t.Fatalf("decode response: %v (body=%s)", err, rec.Body.String())
				}
				if resp.OK || strings.TrimSpace(resp.Error) == "" {
					t.Fatalf("unexpected error response: %+v", resp)
				}
				if lang == "zh-CN" && !strings.Contains(resp.Error, "ICCID 和 IMSI 不能为空") {
					t.Fatalf("expected zh-CN error message, got %q", resp.Error)
				}
				if lang == "en" && !strings.Contains(resp.Error, "ICCID and IMSI cannot be empty") {
					t.Fatalf("expected en error message, got %q", resp.Error)
				}
			})
		}
	}

	if got := cfgMgr.Snapshot().Lines; len(got) != 0 {
		t.Fatalf("expected 0 persisted lines, got %+v", got)
	}
	if got := supMgr.ListStatuses(); len(got) != 0 {
		t.Fatalf("expected 0 supervisor statuses, got %+v", got)
	}
}
