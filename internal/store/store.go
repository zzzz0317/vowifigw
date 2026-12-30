package store

import (
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"time"

	_ "modernc.org/sqlite"
)

// Store wraps a concurrent-friendly SQLite database (WAL mode + busy_timeout)
// for SMS threads, concatenated SMS reassembly fragments, EAP-AKA fast-reauth state, and call logs.
type Store struct {
	db *sql.DB
}

type MessageRecord struct {
	ID         int64     `json:"id"`
	LineID     string    `json:"line_id"`
	IMSI       string    `json:"imsi"`
	Direction  string    `json:"direction"` // "in" | "out"
	Peer       string    `json:"peer"`
	Body       string    `json:"body"`
	Status     string    `json:"status"` // "pending" | "sent" | "delivered" | "failed" | "received"
	Error      string    `json:"error,omitempty"`
	SIPCallID  string    `json:"sip_call_id,omitempty"`
	RPMsgRef   int       `json:"rp_msg_ref,omitempty"`
	PartsTotal int       `json:"parts_total"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type ThreadSummary struct {
	LineID      string    `json:"line_id"`
	Peer        string    `json:"peer"`
	LastBody    string    `json:"last_body"`
	LastStatus  string    `json:"last_status"`
	LastAt      time.Time `json:"last_at"`
	TotalCount  int       `json:"total_count"`
	UnreadCount int       `json:"unread_count"`
}

type SMSFragment struct {
	ID         int64     `json:"id"`
	LineID     string    `json:"line_id"`
	IMSI       string    `json:"imsi"`
	Sender     string    `json:"sender"`
	ConcatRef  int       `json:"concat_ref"`
	TotalParts int       `json:"total_parts"`
	PartNum    int       `json:"part_num"`
	TextPart   string    `json:"text_part"`
	ReceivedAt time.Time `json:"received_at"`
}

type CallRecord struct {
	ID         int64      `json:"id"`
	LineID     string     `json:"line_id"`
	IMSI       string     `json:"imsi"`
	Direction  string     `json:"direction"` // "in" | "out"
	Peer       string     `json:"peer"`
	SIPCallID  string     `json:"sip_call_id,omitempty"`
	Via        string     `json:"via,omitempty"` // "browser" | "sip" | ""
	Status     string     `json:"status"`        // "ringing" | "dialing" | "answered" | "missed" | "rejected" | "busy" | "cancelled" | "failed" | "ended"
	Reason     string     `json:"reason,omitempty"`
	StartedAt  time.Time  `json:"started_at"`
	AnsweredAt *time.Time `json:"answered_at,omitempty"`
	EndedAt    *time.Time `json:"ended_at,omitempty"`
}

// Open opens or creates the SQLite database at dbPath with WAL journaling enabled.
func Open(dbPath string) (*Store, error) {
	if dbPath != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o750); err != nil {
			return nil, fmt.Errorf("create db dir: %w", err)
		}
	}

	dsn := dbPath
	if dbPath != ":memory:" {
		dsn = fmt.Sprintf("file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(ON)", dbPath)
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite: %w", err)
	}
	if dbPath == ":memory:" {
		db.SetMaxOpenConns(1)
	} else {
		db.SetMaxOpenConns(4)
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS messages (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	line_id TEXT NOT NULL,
	imsi TEXT NOT NULL DEFAULT '',
	direction TEXT NOT NULL,
	peer TEXT NOT NULL,
	body TEXT NOT NULL,
	status TEXT NOT NULL DEFAULT 'received',
	error TEXT NOT NULL DEFAULT '',
	sip_call_id TEXT NOT NULL DEFAULT '',
	rp_msg_ref INTEGER NOT NULL DEFAULT 0,
	parts_total INTEGER NOT NULL DEFAULT 1,
	unread INTEGER NOT NULL DEFAULT 0,
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_line_peer_ts ON messages(line_id, peer, created_at);
CREATE INDEX IF NOT EXISTS idx_messages_tracking ON messages(line_id, sip_call_id, rp_msg_ref);
CREATE INDEX IF NOT EXISTS idx_messages_created_at ON messages(created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS sms_fragments (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	line_id TEXT NOT NULL,
	imsi TEXT NOT NULL DEFAULT '',
	sender TEXT NOT NULL,
	concat_ref INTEGER NOT NULL,
	total_parts INTEGER NOT NULL,
	part_num INTEGER NOT NULL,
	text_part TEXT NOT NULL,
	received_at INTEGER NOT NULL,
	UNIQUE(line_id, sender, concat_ref, total_parts, part_num)
);
CREATE INDEX IF NOT EXISTS idx_sms_fragments_lookup ON sms_fragments(line_id, sender, concat_ref, total_parts);

CREATE TABLE IF NOT EXISTS calls (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	line_id TEXT NOT NULL,
	imsi TEXT NOT NULL DEFAULT '',
	direction TEXT NOT NULL,
	peer TEXT NOT NULL,
	sip_call_id TEXT NOT NULL DEFAULT '',
	via TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	started_at INTEGER NOT NULL,
	answered_at INTEGER,
	ended_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_calls_line_ts ON calls(line_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_calls_started_at ON calls(started_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS eap_reauth_cache (
	imsi TEXT PRIMARY KEY,
	reauth_id TEXT NOT NULL,
	mk BLOB NOT NULL,
	k_encr BLOB NOT NULL,
	k_aut BLOB NOT NULL,
	counter INTEGER NOT NULL DEFAULT 1,
	updated_at INTEGER NOT NULL
);
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("migrate sqlite schema: %w", err)
	}
	return s.ensureCallsColumns()
}

func (s *Store) ensureCallsColumns() error {
	rows, err := s.db.Query(`PRAGMA table_info(calls)`)
	if err != nil {
		return fmt.Errorf("inspect calls schema: %w", err)
	}
	defer rows.Close()

	hasVia := false
	hasAnsweredAt := false
	for rows.Next() {
		var (
			cid        int
			name       string
			colType    string
			notNull    int
			defaultVal sql.NullString
			pk         int
		)
		if err := rows.Scan(&cid, &name, &colType, &notNull, &defaultVal, &pk); err != nil {
			return fmt.Errorf("scan calls schema: %w", err)
		}
		switch name {
		case "via":
			hasVia = true
		case "answered_at":
			hasAnsweredAt = true
		}
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("iterate calls schema: %w", err)
	}
	if !hasVia {
		if _, err := s.db.Exec(`ALTER TABLE calls ADD COLUMN via TEXT NOT NULL DEFAULT ''`); err != nil {
			return fmt.Errorf("add calls.via column: %w", err)
		}
	}
	if !hasAnsweredAt {
		if _, err := s.db.Exec(`ALTER TABLE calls ADD COLUMN answered_at INTEGER`); err != nil {
			return fmt.Errorf("add calls.answered_at column: %w", err)
		}
	}
	return nil
}

// AddMessage inserts an inbound or outbound SMS record.
func (s *Store) AddMessage(ctx context.Context, m MessageRecord) (MessageRecord, error) {
	now := time.Now().UTC()
	if m.CreatedAt.IsZero() {
		m.CreatedAt = now
	}
	m.UpdatedAt = now
	if m.PartsTotal <= 0 {
		m.PartsTotal = 1
	}
	unread := 0
	if m.Direction == "in" {
		unread = 1
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO messages (line_id, imsi, direction, peer, body, status, error, sip_call_id, rp_msg_ref, parts_total, unread, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.LineID, m.IMSI, m.Direction, m.Peer, m.Body, m.Status, m.Error,
		m.SIPCallID, m.RPMsgRef, m.PartsTotal, unread,
		m.CreatedAt.UnixMilli(), m.UpdatedAt.UnixMilli(),
	)
	if err != nil {
		return MessageRecord{}, err
	}
	m.ID, _ = res.LastInsertId()
	return m, nil
}

// UpdateMessageStatus updates delivery status by database ID.
func (s *Store) UpdateMessageStatus(ctx context.Context, id int64, status, errMsg string) error {
	_, err := s.db.ExecContext(ctx,
		`UPDATE messages SET status = ?, error = ?, updated_at = ? WHERE id = ?`,
		status, errMsg, time.Now().UTC().UnixMilli(), id,
	)
	return err
}

// UpdateMessageStatusByRef matches an async carrier RP-ACK / RP-ERROR submit report accurately by LineID + (SIPCallID or RPMsgRef).
func (s *Store) UpdateMessageStatusByRef(ctx context.Context, lineID, sipCallID string, rpRef int, status, errMsg string) (int64, error) {
	var id int64
	err := s.db.QueryRowContext(ctx, `
		SELECT id FROM messages
		WHERE line_id = ? AND direction = 'out' AND status IN ('pending', 'sent')
		  AND ((? != '' AND sip_call_id = ?) OR (? > 0 AND rp_msg_ref = ?))
		ORDER BY created_at DESC LIMIT 1`,
		lineID, sipCallID, sipCallID, rpRef, rpRef,
	).Scan(&id)
	if err != nil {
		return 0, err
	}
	if err := s.UpdateMessageStatus(ctx, id, status, errMsg); err != nil {
		return 0, err
	}
	return id, nil
}

// ListThreads returns conversation summaries for a line (or all lines if lineID == "").
func (s *Store) ListThreads(ctx context.Context, lineID string) ([]ThreadSummary, error) {
	query := `
		SELECT m.line_id, m.peer,
		       (SELECT body FROM messages m2 WHERE m2.line_id = m.line_id AND m2.peer = m.peer ORDER BY created_at DESC, id DESC LIMIT 1) AS last_body,
		       (SELECT status FROM messages m2 WHERE m2.line_id = m.line_id AND m2.peer = m.peer ORDER BY created_at DESC, id DESC LIMIT 1) AS last_status,
		       MAX(m.created_at) AS last_ts,
		       COUNT(*) AS total_cnt,
		       SUM(m.unread) AS unread_cnt
		FROM messages m
		WHERE (? = '' OR m.line_id = ?)
		GROUP BY m.line_id, m.peer
		ORDER BY last_ts DESC`
	rows, err := s.db.QueryContext(ctx, query, lineID, lineID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []ThreadSummary
	for rows.Next() {
		var t ThreadSummary
		var ts int64
		if err := rows.Scan(&t.LineID, &t.Peer, &t.LastBody, &t.LastStatus, &ts, &t.TotalCount, &t.UnreadCount); err != nil {
			return nil, err
		}
		t.LastAt = time.UnixMilli(ts).UTC()
		out = append(out, t)
	}
	return out, rows.Err()
}

// MarkThreadRead clears the unread flag for all unread messages in (lineID, peer)
// and returns the number of rows marked as read.
func (s *Store) MarkThreadRead(ctx context.Context, lineID, peer string) (int64, error) {
	res, err := s.db.ExecContext(ctx, `UPDATE messages SET unread = 0 WHERE line_id = ? AND peer = ? AND unread = 1`, lineID, peer)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// ListMessages lists messages in a conversation ordered chronologically, marking inbound messages as read.
func (s *Store) ListMessages(ctx context.Context, lineID, peer string, limit int) ([]MessageRecord, error) {
	if limit <= 0 {
		limit = 200
	}
	_, _ = s.MarkThreadRead(ctx, lineID, peer)

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, line_id, imsi, direction, peer, body, status, error, sip_call_id, rp_msg_ref, parts_total, created_at, updated_at
		FROM (
			SELECT * FROM messages WHERE line_id = ? AND peer = ? ORDER BY created_at DESC, id DESC LIMIT ?
		) sub ORDER BY created_at ASC, id ASC`,
		lineID, peer, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []MessageRecord
	for rows.Next() {
		var m MessageRecord
		var cTs, uTs int64
		if err := rows.Scan(&m.ID, &m.LineID, &m.IMSI, &m.Direction, &m.Peer, &m.Body, &m.Status, &m.Error,
			&m.SIPCallID, &m.RPMsgRef, &m.PartsTotal, &cTs, &uTs); err != nil {
			return nil, err
		}
		m.CreatedAt = time.UnixMilli(cTs).UTC()
		m.UpdatedAt = time.UnixMilli(uTs).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

// ListRecentMessages returns the most recent SMS messages across all lines without modifying unread flags.
func (s *Store) ListRecentMessages(ctx context.Context, limit int) ([]MessageRecord, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, line_id, imsi, direction, peer, body, status, error, sip_call_id, rp_msg_ref, parts_total, created_at, updated_at
		FROM messages
		ORDER BY created_at DESC, id DESC LIMIT ?`,
		limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []MessageRecord
	for rows.Next() {
		var m MessageRecord
		var cTs, uTs int64
		if err := rows.Scan(&m.ID, &m.LineID, &m.IMSI, &m.Direction, &m.Peer, &m.Body, &m.Status, &m.Error,
			&m.SIPCallID, &m.RPMsgRef, &m.PartsTotal, &cTs, &uTs); err != nil {
			return nil, err
		}
		m.CreatedAt = time.UnixMilli(cTs).UTC()
		m.UpdatedAt = time.UnixMilli(uTs).UTC()
		out = append(out, m)
	}
	return out, rows.Err()
}

// UpsertSMSFragment stores one concatenated SMS part and returns all parts currently collected for that reference.
func (s *Store) UpsertSMSFragment(ctx context.Context, f SMSFragment) ([]SMSFragment, error) {
	nowMs := time.Now().UTC().UnixMilli()
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO sms_fragments (line_id, imsi, sender, concat_ref, total_parts, part_num, text_part, received_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(line_id, sender, concat_ref, total_parts, part_num)
		DO UPDATE SET text_part = excluded.text_part, received_at = excluded.received_at`,
		f.LineID, f.IMSI, f.Sender, f.ConcatRef, f.TotalParts, f.PartNum, f.TextPart, nowMs,
	)
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, `
		SELECT id, line_id, imsi, sender, concat_ref, total_parts, part_num, text_part, received_at
		FROM sms_fragments
		WHERE line_id = ? AND sender = ? AND concat_ref = ? AND total_parts = ?
		ORDER BY part_num ASC`,
		f.LineID, f.Sender, f.ConcatRef, f.TotalParts,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var parts []SMSFragment
	for rows.Next() {
		var p SMSFragment
		var rTs int64
		if err := rows.Scan(&p.ID, &p.LineID, &p.IMSI, &p.Sender, &p.ConcatRef, &p.TotalParts, &p.PartNum, &p.TextPart, &rTs); err != nil {
			return nil, err
		}
		p.ReceivedAt = time.UnixMilli(rTs).UTC()
		parts = append(parts, p)
	}
	return parts, rows.Err()
}

// DeleteSMSFragments deletes collected fragments once reassembly completes.
func (s *Store) DeleteSMSFragments(ctx context.Context, lineID, sender string, concatRef, totalParts int) error {
	_, err := s.db.ExecContext(ctx, `
		DELETE FROM sms_fragments
		WHERE line_id = ? AND sender = ? AND concat_ref = ? AND total_parts = ?`,
		lineID, sender, concatRef, totalParts,
	)
	return err
}

// QuerySMSFragments reads currently buffered concatenated SMS parts without modifying them.
func (s *Store) QuerySMSFragments(ctx context.Context, lineID, sender string, concatRef, totalParts int) ([]SMSFragment, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, line_id, imsi, sender, concat_ref, total_parts, part_num, text_part, received_at
		FROM sms_fragments
		WHERE line_id = ? AND sender = ? AND concat_ref = ? AND total_parts = ?
		ORDER BY part_num ASC`,
		lineID, sender, concatRef, totalParts,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var parts []SMSFragment
	for rows.Next() {
		var p SMSFragment
		var rTs int64
		if err := rows.Scan(&p.ID, &p.LineID, &p.IMSI, &p.Sender, &p.ConcatRef, &p.TotalParts, &p.PartNum, &p.TextPart, &rTs); err != nil {
			return nil, err
		}
		p.ReceivedAt = time.UnixMilli(rTs).UTC()
		parts = append(parts, p)
	}
	return parts, rows.Err()
}

// ListCalls returns recent call records for a line (or all lines when lineID == "").
func (s *Store) ListCalls(ctx context.Context, lineID string, limit int) ([]CallRecord, error) {
	if limit <= 0 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
		SELECT id, line_id, imsi, direction, peer, sip_call_id, via, status, reason, started_at, answered_at, ended_at
		FROM calls
		WHERE (? = '' OR line_id = ?)
		ORDER BY started_at DESC, id DESC LIMIT ?`,
		lineID, lineID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []CallRecord
	for rows.Next() {
		var c CallRecord
		var sTs int64
		var aTs sql.NullInt64
		var eTs sql.NullInt64
		if err := rows.Scan(&c.ID, &c.LineID, &c.IMSI, &c.Direction, &c.Peer, &c.SIPCallID, &c.Via, &c.Status, &c.Reason, &sTs, &aTs, &eTs); err != nil {
			return nil, err
		}
		c.StartedAt = time.UnixMilli(sTs).UTC()
		if aTs.Valid {
			t := time.UnixMilli(aTs.Int64).UTC()
			c.AnsweredAt = &t
		}
		if eTs.Valid {
			t := time.UnixMilli(eTs.Int64).UTC()
			c.EndedAt = &t
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// GetCall fetches a single call record by its database ID.
func (s *Store) GetCall(ctx context.Context, id int64) (CallRecord, error) {
	var c CallRecord
	var sTs int64
	var aTs sql.NullInt64
	var eTs sql.NullInt64
	err := s.db.QueryRowContext(ctx, `
		SELECT id, line_id, imsi, direction, peer, sip_call_id, via, status, reason, started_at, answered_at, ended_at
		FROM calls WHERE id = ?`, id,
	).Scan(&c.ID, &c.LineID, &c.IMSI, &c.Direction, &c.Peer, &c.SIPCallID, &c.Via, &c.Status, &c.Reason, &sTs, &aTs, &eTs)
	if err != nil {
		return CallRecord{}, err
	}
	c.StartedAt = time.UnixMilli(sTs).UTC()
	if aTs.Valid {
		t := time.UnixMilli(aTs.Int64).UTC()
		c.AnsweredAt = &t
	}
	if eTs.Valid {
		t := time.UnixMilli(eTs.Int64).UTC()
		c.EndedAt = &t
	}
	return c, nil
}

// AddCall inserts a new call log entry.
func (s *Store) AddCall(ctx context.Context, c CallRecord) (CallRecord, error) {
	if c.StartedAt.IsZero() {
		c.StartedAt = time.Now().UTC()
	}
	var answeredAt any
	if c.AnsweredAt != nil {
		answeredAt = c.AnsweredAt.UTC().UnixMilli()
	}
	res, err := s.db.ExecContext(ctx, `
		INSERT INTO calls (line_id, imsi, direction, peer, sip_call_id, via, status, reason, started_at, answered_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		c.LineID, c.IMSI, c.Direction, c.Peer, c.SIPCallID, c.Via, c.Status, c.Reason, c.StartedAt.UnixMilli(), answeredAt,
	)
	if err != nil {
		return CallRecord{}, err
	}
	c.ID, _ = res.LastInsertId()
	return c, nil
}

// MarkCallRinging transitions a dialing call record to ringing status.
func (s *Store) MarkCallRinging(ctx context.Context, id int64) (CallRecord, bool, error) {
	res, err := s.db.ExecContext(ctx,
		`UPDATE calls SET status = 'ringing' WHERE id = ? AND status = 'dialing'`,
		id,
	)
	if err != nil {
		return CallRecord{}, false, err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return CallRecord{}, false, nil
	}
	rec, err := s.GetCall(ctx, id)
	if err != nil {
		return CallRecord{}, false, err
	}
	return rec, true, nil
}

// MarkCallAnswered marks a call as answered at answeredAt without setting ended_at.
func (s *Store) MarkCallAnswered(ctx context.Context, id int64, via string, answeredAt time.Time) (CallRecord, error) {
	if answeredAt.IsZero() {
		answeredAt = time.Now().UTC()
	}
	_, err := s.db.ExecContext(ctx,
		`UPDATE calls SET status = 'answered', answered_at = ?, via = CASE WHEN ? != '' THEN ? ELSE via END WHERE id = ?`,
		answeredAt.UTC().UnixMilli(), via, via, id,
	)
	if err != nil {
		return CallRecord{}, err
	}
	return s.GetCall(ctx, id)
}

// FinalizeCall updates a call's final disposition.
func (s *Store) FinalizeCall(ctx context.Context, id int64, status, reason string) error {
	now := time.Now().UTC().UnixMilli()
	_, err := s.db.ExecContext(ctx,
		`UPDATE calls SET status = ?, reason = ?, ended_at = ? WHERE id = ?`,
		status, reason, now, id,
	)
	return err
}

// FinalizeCallAndGet updates a call's final disposition and returns the updated record.
func (s *Store) FinalizeCallAndGet(ctx context.Context, id int64, status, reason string) (CallRecord, error) {
	if err := s.FinalizeCall(ctx, id, status, reason); err != nil {
		return CallRecord{}, err
	}
	return s.GetCall(ctx, id)
}
