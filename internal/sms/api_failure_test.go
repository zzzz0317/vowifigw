package sms

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
	"github.com/zzzz0317/vowifigw/internal/sms/tpdu"
	"github.com/zzzz0317/vowifigw/internal/store"
)

func TestHandleSubmitReportAPIFailureCallback(t *testing.T) {
	db, err := store.Open(":memory:")
	if err != nil {
		t.Fatalf("open memory store: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	ctx := context.Background()
	eng := NewEngine(db, slog.New(slog.NewTextHandler(io.Discard, nil)), nil)

	type failCall struct {
		line   config.LineConfig
		to     string
		body   string
		reason string
	}
	var fails []failCall
	eng.SetOnAPIFailure(func(line config.LineConfig, to, body, reason string) {
		fails = append(fails, failCall{line: line, to: to, body: body, reason: reason})
	})

	line := config.LineConfig{ID: "1", Name: "UK Line", IMSI: "234101234567890", MSISDN: "+447700900001"}

	recAPI, err := db.AddMessage(ctx, store.MessageRecord{
		LineID: "1", IMSI: line.IMSI, Direction: "out", Peer: "+447700900111", Body: "api body", Status: "sent", RPMsgRef: 11, PartsTotal: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	recUI, err := db.AddMessage(ctx, store.MessageRecord{
		LineID: "1", IMSI: line.IMSI, Direction: "out", Peer: "+447700900222", Body: "ui body", Status: "sent", RPMsgRef: 12, PartsTotal: 1,
	})
	if err != nil {
		t.Fatal(err)
	}
	recOK, err := db.AddMessage(ctx, store.MessageRecord{
		LineID: "1", IMSI: line.IMSI, Direction: "out", Peer: "+447700900333", Body: "ok body", Status: "sent", RPMsgRef: 13, PartsTotal: 1,
	})
	if err != nil {
		t.Fatal(err)
	}

	eng.trackers[recAPI.ID] = &messageTracker{MessageID: recAPI.ID, LineID: "1", Line: line, Peer: "+447700900111", Body: "api body", FromAPI: true, TotalParts: 1}
	eng.registerInflight(&inflightPart{MessageID: recAPI.ID, LineID: "1", CallID: "cid-api", RPRef: 11, PartIdx: 1, TotalParts: 1})

	eng.trackers[recUI.ID] = &messageTracker{MessageID: recUI.ID, LineID: "1", Line: line, Peer: "+447700900222", Body: "ui body", FromAPI: false, TotalParts: 1}
	eng.registerInflight(&inflightPart{MessageID: recUI.ID, LineID: "1", CallID: "cid-ui", RPRef: 12, PartIdx: 1, TotalParts: 1})

	eng.trackers[recOK.ID] = &messageTracker{MessageID: recOK.ID, LineID: "1", Line: line, Peer: "+447700900333", Body: "ok body", FromAPI: true, TotalParts: 1}
	eng.registerInflight(&inflightPart{MessageID: recOK.ID, LineID: "1", CallID: "cid-ok", RPRef: 13, PartIdx: 1, TotalParts: 1})

	makeReq := func(inReplyTo string) *ua.Message {
		m := &ua.Message{Method: "MESSAGE"}
		m.SetHeader("In-Reply-To", inReplyTo)
		return m
	}

	// Non-API RP-ERROR must not invoke onAPIFailure.
	eng.handleSubmitReport(ctx, "1", makeReq("cid-ui"), tpdu.SubmitReport{Success: false, RPMsgRef: 12, Cause: 21, Reason: "Short message transfer rejected"})
	// API RP-ACK success must not invoke onAPIFailure.
	eng.handleSubmitReport(ctx, "1", makeReq("cid-ok"), tpdu.SubmitReport{Success: true, RPMsgRef: 13})
	if len(fails) != 0 {
		t.Fatalf("unexpected onAPIFailure calls before API failure: %+v", fails)
	}

	// API RP-ERROR must invoke onAPIFailure exactly once with full details.
	eng.handleSubmitReport(ctx, "1", makeReq("cid-api"), tpdu.SubmitReport{Success: false, RPMsgRef: 11, Cause: 21, Reason: "Short message transfer rejected"})
	if len(fails) != 1 {
		t.Fatalf("onAPIFailure calls = %d, want 1 (%+v)", len(fails), fails)
	}
	got := fails[0]
	if got.line.ID != "1" || got.to != "+447700900111" || got.body != "api body" || !strings.Contains(got.reason, "RP-Cause 21") {
		t.Fatalf("unexpected onAPIFailure payload: %+v", got)
	}
}
