package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/zzzz0317/vowifigw/internal/store"
)

func TestListMessagesMarksReadAndBroadcasts(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	for _, msg := range []store.MessageRecord{
		{LineID: "1", IMSI: "234100000000001", Direction: "in", Peer: "+447700900111", Body: "first", Status: "received"},
		{LineID: "1", IMSI: "234100000000001", Direction: "in", Peer: "+447700900111", Body: "second", Status: "received"},
		{LineID: "1", IMSI: "234100000000001", Direction: "in", Peer: "+447700900222", Body: "other", Status: "received"},
	} {
		if _, err := db.AddMessage(ctx, msg); err != nil {
			t.Fatalf("add message: %v", err)
		}
	}

	s := &Server{
		db:        db,
		wsClients: make(map[*websocket.Conn]struct{}),
		mux:       http.NewServeMux(),
	}
	s.registerRoutes()

	wsReady := make(chan struct{})
	wsSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		s.wsMu.Lock()
		s.wsClients[conn] = struct{}{}
		s.wsMu.Unlock()
		close(wsReady)
		defer func() {
			s.wsMu.Lock()
			delete(s.wsClients, conn)
			s.wsMu.Unlock()
			_ = conn.CloseNow()
		}()
		for {
			if _, _, err := conn.Read(r.Context()); err != nil {
				return
			}
		}
	}))
	t.Cleanup(wsSrv.Close)

	wsURL := "ws" + strings.TrimPrefix(wsSrv.URL, "http")
	dialCtx, dialCancel := context.WithTimeout(ctx, 5*time.Second)
	defer dialCancel()
	clientConn, _, err := websocket.Dial(dialCtx, wsURL, nil)
	if err != nil {
		t.Fatalf("dial ws: %v", err)
	}
	t.Cleanup(func() { _ = clientConn.CloseNow() })

	select {
	case <-wsReady:
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for websocket client registration")
	}

	getUnread := func() map[string]int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, "/api/messages/threads", nil)
		rec := httptest.NewRecorder()
		s.handleListThreads(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("list threads status = %d body=%s", rec.Code, rec.Body.String())
		}
		var payload struct {
			Threads []store.ThreadSummary `json:"threads"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
			t.Fatalf("decode threads: %v", err)
		}
		out := make(map[string]int, len(payload.Threads))
		for _, th := range payload.Threads {
			out[th.Peer] = th.UnreadCount
		}
		return out
	}

	unread := getUnread()
	if unread["+447700900111"] != 2 || unread["+447700900222"] != 1 {
		t.Fatalf("initial unread counts = %+v, want {+447700900111:2 +447700900222:1}", unread)
	}

	req := httptest.NewRequest(http.MethodGet, "/api/lines/1/messages?peer=%2B447700900111", nil)
	rec := httptest.NewRecorder()
	s.mux.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("list messages status = %d body=%s", rec.Code, rec.Body.String())
	}
	var resp struct {
		Messages   []store.MessageRecord `json:"messages"`
		MarkedRead int64                 `json:"marked_read"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatalf("decode messages: %v", err)
	}
	if len(resp.Messages) != 2 {
		t.Fatalf("len(messages) = %d, want 2", len(resp.Messages))
	}
	if resp.MarkedRead != 2 {
		t.Fatalf("marked_read = %d, want 2", resp.MarkedRead)
	}

	readCtx, readCancel := context.WithTimeout(ctx, 5*time.Second)
	defer readCancel()
	_, data, err := clientConn.Read(readCtx)
	if err != nil {
		t.Fatalf("read ws broadcast: %v", err)
	}
	var ev struct {
		Type   string `json:"type"`
		LineID string `json:"line_id"`
		Peer   string `json:"peer"`
	}
	if err := json.Unmarshal(data, &ev); err != nil {
		t.Fatalf("decode ws broadcast %q: %v", string(data), err)
	}
	if ev.Type != "sms_read" || ev.LineID != "1" || ev.Peer != "+447700900111" {
		t.Fatalf("ws broadcast = %+v, want {Type:sms_read LineID:1 Peer:+447700900111}", ev)
	}

	unread = getUnread()
	if unread["+447700900111"] != 0 || unread["+447700900222"] != 1 {
		t.Fatalf("after read unread counts = %+v, want {+447700900111:0 +447700900222:1}", unread)
	}

	req2 := httptest.NewRequest(http.MethodGet, "/api/lines/1/messages?peer=%2B447700900111", nil)
	rec2 := httptest.NewRecorder()
	s.mux.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second list messages status = %d body=%s", rec2.Code, rec2.Body.String())
	}
	var resp2 struct {
		MarkedRead int64 `json:"marked_read"`
	}
	if err := json.Unmarshal(rec2.Body.Bytes(), &resp2); err != nil {
		t.Fatalf("decode second messages response: %v", err)
	}
	if resp2.MarkedRead != 0 {
		t.Fatalf("second marked_read = %d, want 0", resp2.MarkedRead)
	}
}
