package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"
)

func TestCallsMigrationAddsViaAndAnsweredAt(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.sqlite")
	rawDB, err := sql.Open("sqlite", dbPath)
	if err != nil {
		t.Fatalf("open legacy sqlite: %v", err)
	}
	legacySchema := `
CREATE TABLE calls (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	line_id TEXT NOT NULL,
	imsi TEXT NOT NULL DEFAULT '',
	direction TEXT NOT NULL,
	peer TEXT NOT NULL,
	sip_call_id TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	started_at INTEGER NOT NULL,
	ended_at INTEGER
);
INSERT INTO calls (line_id, imsi, direction, peer, sip_call_id, status, reason, started_at, ended_at)
VALUES ('1', '234101000000001', 'in', '+447700900123', 'legacy-cid', 'ended', 'remote hangup', 1700000000000, 1700000030000);
`
	if _, err := rawDB.Exec(legacySchema); err != nil {
		_ = rawDB.Close()
		t.Fatalf("seed legacy schema: %v", err)
	}
	if err := rawDB.Close(); err != nil {
		t.Fatalf("close legacy sqlite: %v", err)
	}

	s, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated db: %v", err)
	}
	defer s.Close()

	calls, err := s.ListCalls(context.Background(), "", 10)
	if err != nil {
		t.Fatalf("ListCalls: %v", err)
	}
	if len(calls) != 1 {
		t.Fatalf("got %d calls, want 1", len(calls))
	}
	if calls[0].Via != "" {
		t.Fatalf("legacy call Via = %q, want empty", calls[0].Via)
	}
	if calls[0].AnsweredAt != nil {
		t.Fatalf("legacy call AnsweredAt = %v, want nil", calls[0].AnsweredAt)
	}
	if calls[0].EndedAt == nil {
		t.Fatal("legacy call EndedAt = nil, want non-nil")
	}
}

func TestCallLifecycleTransitions(t *testing.T) {
	s, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open memory db: %v", err)
	}
	defer s.Close()

	ctx := context.Background()
	started := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	rec, err := s.AddCall(ctx, CallRecord{
		LineID:    "1",
		IMSI:      "234101000000001",
		Direction: "out",
		Peer:      "+447700900456",
		SIPCallID: "cid-1",
		Via:       "sip",
		Status:    "dialing",
		StartedAt: started,
	})
	if err != nil {
		t.Fatalf("AddCall: %v", err)
	}
	if rec.Via != "sip" || rec.Status != "dialing" || rec.AnsweredAt != nil || rec.EndedAt != nil {
		t.Fatalf("unexpected initial record: %+v", rec)
	}

	ringRec, changed, err := s.MarkCallRinging(ctx, rec.ID)
	if err != nil {
		t.Fatalf("MarkCallRinging: %v", err)
	}
	if !changed || ringRec.Status != "ringing" || ringRec.Via != "sip" || ringRec.AnsweredAt != nil || ringRec.EndedAt != nil {
		t.Fatalf("unexpected ringing record: changed=%v rec=%+v", changed, ringRec)
	}
	if _, changedAgain, err := s.MarkCallRinging(ctx, rec.ID); err != nil || changedAgain {
		t.Fatalf("second MarkCallRinging: changed=%v err=%v, want false/nil", changedAgain, err)
	}

	answeredAt := started.Add(12 * time.Second)
	ansRec, err := s.MarkCallAnswered(ctx, rec.ID, "", answeredAt)
	if err != nil {
		t.Fatalf("MarkCallAnswered: %v", err)
	}
	if ansRec.Status != "answered" || ansRec.Via != "sip" || ansRec.AnsweredAt == nil || !ansRec.AnsweredAt.Equal(answeredAt) || ansRec.EndedAt != nil {
		t.Fatalf("unexpected answered record: %+v", ansRec)
	}

	// Override via when an inbound call initially recorded with empty via is answered.
	inRec, err := s.AddCall(ctx, CallRecord{
		LineID:    "1",
		IMSI:      "234101000000001",
		Direction: "in",
		Peer:      "+447700900789",
		SIPCallID: "cid-2",
		Status:    "ringing",
		StartedAt: started,
	})
	if err != nil {
		t.Fatalf("AddCall inbound: %v", err)
	}
	inAns, err := s.MarkCallAnswered(ctx, inRec.ID, "sip", answeredAt)
	if err != nil {
		t.Fatalf("MarkCallAnswered inbound: %v", err)
	}
	if inAns.Via != "sip" || inAns.EndedAt != nil {
		t.Fatalf("unexpected inbound answered record: %+v", inAns)
	}

	endRec, err := s.FinalizeCallAndGet(ctx, rec.ID, "ended", "remote hangup")
	if err != nil {
		t.Fatalf("FinalizeCallAndGet: %v", err)
	}
	if endRec.Status != "ended" || endRec.Reason != "remote hangup" || endRec.Via != "sip" || endRec.AnsweredAt == nil || !endRec.AnsweredAt.Equal(answeredAt) || endRec.EndedAt == nil {
		t.Fatalf("unexpected finalized record: %+v", endRec)
	}
}
