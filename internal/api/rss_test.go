package api

import (
	"context"
	"encoding/xml"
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
	"github.com/zzzz0317/vowifigw/internal/logging"
	"github.com/zzzz0317/vowifigw/internal/store"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

func newRSSTestServer(t *testing.T) (*Server, *store.Store, *config.Manager, *supervisor.Manager) {
	t.Helper()
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	hash, err := auth.HashPassword(testAdminPassword)
	if err != nil {
		t.Fatal(err)
	}
	authMgr, err := auth.NewManager("admin", hash, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	logHub := logging.NewHub("error", 50, io.Discard)
	supMgr := supervisor.NewManager(t.Context(), cfgMgr, nil, logHub, nil)
	t.Cleanup(supMgr.ShutdownAll)

	s := &Server{
		cfgMgr:  cfgMgr,
		supMgr:  supMgr,
		db:      db,
		logHub:  logHub,
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		authMgr: authMgr,
		mux:     http.NewServeMux(),
	}
	s.registerRoutes()
	return s, db, cfgMgr, supMgr
}

func TestRSSFeedAuthOrderingStatusAndUnreadSafety(t *testing.T) {
	s, db, cfgMgr, supMgr := newRSSTestServer(t)
	handler := s.Handler()

	// Disabled RSS returns 404 even without management login cookie.
	req := httptest.NewRequest(http.MethodGet, "/api/rss?token=secret123", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("disabled RSS status = %d, want 404", rec.Code)
	}

	// Settings API validation: reject empty token when enabled and whitespace token.
	for _, bad := range []string{
		`{"notifications":{"rss":{"enabled":true,"token":""}}}`,
		`{"notifications":{"rss":{"enabled":true,"token":"bad token"}}}`,
		`{"notifications":{"rss":{"enabled":false,"token":"bad\ttoken"}}}`,
	} {
		r := runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, bad)
		if r.Code != http.StatusBadRequest {
			t.Fatalf("PUT settings %s status = %d body=%s, want 400", bad, r.Code, r.Body.String())
		}
	}

	// Enable RSS with token and Chinese locale.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Language = "zh-CN"
		c.Notifications.RSS = config.RSSConfig{
			Enabled: true,
			Token:   "rss-secret-token-2026",
			SMS:     true,
			Calls:   true,
			Status:  true,
		}
	})

	// Missing or invalid token returns 401.
	for _, path := range []string{"/api/rss", "/api/rss?token=wrong", "/api/rss.xml?token=wrong"} {
		req = httptest.NewRequest(http.MethodGet, path, nil)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("GET %s status = %d, want 401", path, rec.Code)
		}
	}

	// Seed 2 lines: line 1 disabled (stopped), line 2 started without HAL (NO_CARD fault).
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "Backup SIM",
		Enabled:     false,
		ICCID:       "8944100000000000001",
		IMSI:        "234101000000001",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "secret-password-1"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "2",
		Name:        "Primary <UK>",
		Enabled:     true,
		ICCID:       "8944100000000000002",
		IMSI:        "234101000000002",
		MSISDN:      "+447700900123",
		SIPAccounts: []config.SIPAccount{{Username: "sim2", Password: "secret-password-2"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := supMgr.StartLine("2"); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		found := false
		for _, st := range supMgr.ListStatuses() {
			if st.LineID == "2" && st.Phase == supervisor.PhaseNoCard {
				found = true
				break
			}
		}
		if found {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	var latestStatusAt time.Time
	for _, st := range supMgr.ListStatuses() {
		if st.UpdatedAt.After(latestStatusAt) {
			latestStatusAt = st.UpdatedAt.UTC()
		}
	}

	ctx := context.Background()
	t1 := time.Date(2026, 12, 30, 1, 0, 0, 0, time.UTC)
	t2 := time.Date(2026, 12, 30, 2, 0, 0, 0, time.UTC)
	t3 := time.Date(2026, 12, 30, 3, 0, 0, 0, time.UTC)

	if _, err := db.AddMessage(ctx, store.MessageRecord{
		LineID:    "2",
		IMSI:      "234101000000002",
		Direction: "in",
		Peer:      "+441234567890",
		Body:      "Code & <1234>\x07",
		Status:    "received",
		CreatedAt: t3,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddMessage(ctx, store.MessageRecord{
		LineID:    "2",
		IMSI:      "234101000000002",
		Direction: "out",
		Peer:      "+441234567890",
		Body:      "Reply",
		Status:    "delivered",
		CreatedAt: t1,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddCall(ctx, store.CallRecord{
		LineID:    "2",
		IMSI:      "234101000000002",
		Direction: "in",
		Peer:      "+449999999999",
		Status:    "answered",
		StartedAt: t2,
	}); err != nil {
		t.Fatal(err)
	}

	fetchFeed := func(path string) rssFeed {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, path, nil)
		r.Host = "gw.local:8443"
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s status = %d body=%s", path, w.Code, w.Body.String())
		}
		if ct := w.Header().Get("Content-Type"); !strings.Contains(ct, "application/rss+xml") {
			t.Fatalf("Content-Type = %q, want application/rss+xml", ct)
		}
		if strings.Contains(w.Body.String(), "rss-secret-token-2026") {
			t.Fatalf("RSS XML leaked subscription token:\n%s", w.Body.String())
		}
		var parsed rssFeed
		if err := xml.Unmarshal(w.Body.Bytes(), &parsed); err != nil {
			t.Fatalf("invalid RSS XML: %v\n%s", err, w.Body.String())
		}
		return parsed
	}

	feed := fetchFeed("/api/rss?token=rss-secret-token-2026")
	if feed.Version != "2.0" {
		t.Fatalf("RSS version = %q, want 2.0", feed.Version)
	}
	if len(feed.Channel.Items) != 4 {
		t.Fatalf("expected 4 items (1 status + 2 sms + 1 call), got %d: %+v", len(feed.Channel.Items), feed.Channel.Items)
	}

	// Item 0 must be the single pinned status item with the latest line UpdatedAt and both configured lines.
	top := feed.Channel.Items[0]
	if top.GUID.Value != "vowifigw:status:current" || top.Category != "status" {
		t.Fatalf("top item is not pinned current status: %+v", top)
	}
	wantStatusDate := latestStatusAt.Truncate(time.Second).Format(time.RFC1123Z)
	if top.PubDate != wantStatusDate {
		t.Fatalf("status pubDate = %q, want %q", top.PubDate, wantStatusDate)
	}
	if !strings.Contains(top.Title, "故障") ||
		!strings.Contains(top.Description, "Backup SIM") ||
		!strings.Contains(top.Description, "Primary &lt;UK&gt;") ||
		!strings.Contains(top.Description, "NO_CARD") {
		t.Fatalf("status item missing expected line info:\ntitle=%s\ndesc=%s", top.Title, top.Description)
	}

	// Verify only 1 status item exists and timeline items are sorted newest-first below it.
	if feed.Channel.Items[1].Category != "sms" || !strings.Contains(feed.Channel.Items[1].Description, "Code &amp; &lt;1234&gt;") {
		t.Fatalf("item 1 = %+v, want newest inbound SMS", feed.Channel.Items[1])
	}
	if feed.Channel.Items[2].Category != "call" || !strings.Contains(feed.Channel.Items[2].Title, "+449999999999") {
		t.Fatalf("item 2 = %+v, want call record", feed.Channel.Items[2])
	}
	if feed.Channel.Items[3].Category != "sms" || !strings.Contains(feed.Channel.Items[3].Description, "Reply") {
		t.Fatalf("item 3 = %+v, want oldest outbound SMS", feed.Channel.Items[3])
	}

	// Polling RSS must not clear SMS unread counts.
	threads, err := db.ListThreads(ctx, "2")
	if err != nil || len(threads) != 1 || threads[0].UnreadCount != 1 {
		t.Fatalf("RSS poll altered unread count: threads=%+v err=%v", threads, err)
	}

	// Also verify /api/rss.xml alias and partial settings toggles filtering categories.
	feedAlias := fetchFeed("/api/rss.xml?token=rss-secret-token-2026")
	if feedAlias.Channel.Items[0].PubDate != top.PubDate {
		t.Fatalf("repeated RSS poll changed status pubDate: %q -> %q", top.PubDate, feedAlias.Channel.Items[0].PubDate)
	}

	rec = runJSONHandler(t, s.handleUpdateSettings, http.MethodPut, `{"notifications":{"rss":{"sms":false,"calls":true,"status":false}}}`)
	if rec.Code != http.StatusOK {
		t.Fatalf("toggle RSS categories status = %d body=%s", rec.Code, rec.Body.String())
	}
	filtered := fetchFeed("/api/rss?token=rss-secret-token-2026")
	if len(filtered.Channel.Items) != 1 || filtered.Channel.Items[0].Category != "call" {
		t.Fatalf("expected only call item after filtering, got %+v", filtered.Channel.Items)
	}
	// Omitting rss.token must preserve it.
	if cfgMgr.Snapshot().Notifications.RSS.Token != "rss-secret-token-2026" {
		t.Fatalf("partial RSS update did not preserve token")
	}
}
