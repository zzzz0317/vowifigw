package api

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/hal/esim"
)

func newESIMTestServer(t *testing.T) *Server {
	t.Helper()
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	return &Server{
		cfgMgr:  cfgMgr,
		esimSvc: esim.NewService(cfgMgr, nil, logger),
		logger:  logger,
		mux:     http.NewServeMux(),
	}
}

func TestESIMExecRejectsRawArgsAndUnknownFields(t *testing.T) {
	s := newESIMTestServer(t)
	for _, body := range []string{
		`{"reader_name":"reader","aid":"","args":["profile","list"]}`,
		`{"reader_name":"reader","aid":"","operation":"profile_list","unexpected":true}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/esim/exec", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.handleESIMExec(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("raw/unknown eSIM request status = %d, want 400 (body=%s)", rec.Code, body)
		}
	}
}

func TestESIMExecRejectsUnsafeOperationParameters(t *testing.T) {
	s := newESIMTestServer(t)
	for _, body := range []string{
		`{"operation":"profile_list","iccid":"8944110068954212291"}`,
		`{"operation":"profile_enable","iccid":"not-an-iccid"}`,
		`{"operation":"profile_download","activation_code":"http://attacker.example/x"}`,
		`{"operation":"notification_process","sequence":"1;rm"}`,
	} {
		req := httptest.NewRequest(http.MethodPost, "/api/esim/exec", strings.NewReader(body))
		rec := httptest.NewRecorder()
		s.handleESIMExec(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("unsafe eSIM operation status = %d, want 400 (body=%s)", rec.Code, body)
		}
	}
}
