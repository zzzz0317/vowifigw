package logging

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Entry represents a structured log record tagged with SIM/Reader context for multi-card debugging.
type Entry struct {
	Seq       uint64            `json:"seq"`
	Timestamp time.Time         `json:"ts"`
	Level     string            `json:"level"`
	Module    string            `json:"module,omitempty"`
	LineID    string            `json:"line_id,omitempty"`
	Slot      string            `json:"slot,omitempty"`
	ICCID     string            `json:"iccid,omitempty"`
	IMSI      string            `json:"imsi,omitempty"`
	Message   string            `json:"msg"`
	Attrs     map[string]string `json:"attrs,omitempty"`
}

// Subscriber receives live log entries for WebSocket streaming.
type Subscriber chan Entry

// Hub manages structured logging output, an in-memory ring buffer, and live subscribers.
type Hub struct {
	mu       sync.RWMutex
	ring     []Entry
	capacity int
	head     int
	count    int
	seq      atomic.Uint64
	subs     map[Subscriber]struct{}
	logger   *slog.Logger
	levelVar *slog.LevelVar
}

// NewHub initializes the logging hub with the given level ("debug", "info", "warn", "error") and ring buffer capacity.
func NewHub(level string, ringCapacity int, out io.Writer) *Hub {
	if ringCapacity <= 0 {
		ringCapacity = 2000
	}
	if out == nil {
		out = os.Stdout
	}
	lv := &slog.LevelVar{}
	lv.Set(parseLevel(level))

	h := &Hub{
		ring:     make([]Entry, ringCapacity),
		capacity: ringCapacity,
		subs:     make(map[Subscriber]struct{}),
		levelVar: lv,
	}

	baseHandler := slog.NewTextHandler(out, &slog.HandlerOptions{
		Level: lv,
	})
	h.logger = slog.New(&teeHandler{
		hub:   h,
		inner: baseHandler,
	})
	return h
}

func parseLevel(lvl string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(lvl)) {
	case "debug":
		return slog.LevelDebug
	case "warn", "warning":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// SetLevel dynamically updates the log level.
func (h *Hub) SetLevel(level string) {
	h.levelVar.Set(parseLevel(level))
}

// Logger returns the root *slog.Logger.
func (h *Hub) Logger() *slog.Logger {
	return h.logger
}

// WithModule returns a child logger tagged with a module name (e.g., "hal.ccid", "epdg.ike").
func (h *Hub) WithModule(module string) *slog.Logger {
	return h.logger.With(slog.String("module", module))
}

// ForLine returns a child logger tagged with module + SIM card dimensions (line_id, slot, iccid, imsi).
func (h *Hub) ForLine(module, lineID, slot, iccid, imsi string) *slog.Logger {
	args := []any{slog.String("module", module)}
	if lineID != "" {
		args = append(args, slog.String("line_id", lineID))
	}
	if slot != "" {
		args = append(args, slog.String("slot", slot))
	}
	if iccid != "" {
		args = append(args, slog.String("iccid", iccid))
	}
	if imsi != "" {
		args = append(args, slog.String("imsi", imsi))
	}
	return h.logger.With(args...)
}

// Filter specifies optional criteria when querying recent logs.
type Filter struct {
	LineID string
	IMSI   string
	Slot   string
	Module string
	Level  string
	Limit  int
}

// Query returns recent entries from the ring buffer matching the filter, ordered oldest to newest.
func (h *Hub) Query(f Filter) []Entry {
	h.mu.RLock()
	defer h.mu.RUnlock()

	if h.count == 0 {
		return nil
	}
	limit := f.Limit
	if limit <= 0 || limit > h.count {
		limit = h.count
	}
	minLvl := slog.LevelDebug
	if f.Level != "" {
		minLvl = parseLevel(f.Level)
	}

	start := (h.head - h.count + h.capacity) % h.capacity
	matched := make([]Entry, 0, limit)
	for i := 0; i < h.count; i++ {
		e := h.ring[(start+i)%h.capacity]
		if f.LineID != "" && e.LineID != f.LineID {
			continue
		}
		if f.IMSI != "" && e.IMSI != f.IMSI {
			continue
		}
		if f.Slot != "" && e.Slot != f.Slot {
			continue
		}
		if f.Module != "" && !strings.HasPrefix(e.Module, f.Module) {
			continue
		}
		if f.Level != "" && parseLevel(e.Level) < minLvl {
			continue
		}
		matched = append(matched, e)
	}
	if len(matched) > limit {
		matched = matched[len(matched)-limit:]
	}
	return matched
}

// Subscribe creates a buffered channel receiving real-time log entries and a cleanup function.
func (h *Hub) Subscribe(bufSize int) (Subscriber, func()) {
	if bufSize <= 0 {
		bufSize = 256
	}
	ch := make(Subscriber, bufSize)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()

	cancel := func() {
		h.mu.Lock()
		if _, ok := h.subs[ch]; ok {
			delete(h.subs, ch)
			close(ch)
		}
		h.mu.Unlock()
	}
	return ch, cancel
}

func (h *Hub) appendEntry(e Entry) {
	e.Seq = h.seq.Add(1)
	h.mu.Lock()
	h.ring[h.head] = e
	h.head = (h.head + 1) % h.capacity
	if h.count < h.capacity {
		h.count++
	}
	for ch := range h.subs {
		select {
		case ch <- e:
		default:
			// Drop on slow consumer to never block protocol workers
		}
	}
	h.mu.Unlock()
}

type teeHandler struct {
	hub       *Hub
	inner     slog.Handler
	preAttrs  []slog.Attr
	groupName string
}

func (t *teeHandler) Enabled(ctx context.Context, lvl slog.Level) bool {
	return t.inner.Enabled(ctx, lvl)
}

func (t *teeHandler) Handle(ctx context.Context, r slog.Record) error {
	e := Entry{
		Timestamp: r.Time,
		Level:     strings.ToLower(r.Level.String()),
		Message:   r.Message,
	}
	extra := make(map[string]string)

	consume := func(a slog.Attr) {
		a.Value = a.Value.Resolve()
		key := a.Key
		if t.groupName != "" {
			key = t.groupName + "." + key
		}
		val := fmt.Sprint(a.Value.Any())
		switch key {
		case "module":
			e.Module = val
		case "line_id":
			e.LineID = val
		case "slot":
			e.Slot = val
		case "iccid":
			e.ICCID = val
		case "imsi":
			e.IMSI = val
		default:
			if key != "" {
				extra[key] = val
			}
		}
	}

	for _, a := range t.preAttrs {
		consume(a)
	}
	r.Attrs(func(a slog.Attr) bool {
		consume(a)
		return true
	})
	if len(extra) > 0 {
		e.Attrs = extra
	}

	t.hub.appendEntry(e)
	return t.inner.Handle(ctx, r)
}

func (t *teeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	combined := make([]slog.Attr, 0, len(t.preAttrs)+len(attrs))
	combined = append(combined, t.preAttrs...)
	combined = append(combined, attrs...)
	return &teeHandler{
		hub:       t.hub,
		inner:     t.inner.WithAttrs(attrs),
		preAttrs:  combined,
		groupName: t.groupName,
	}
}

func (t *teeHandler) WithGroup(name string) slog.Handler {
	gn := name
	if t.groupName != "" {
		gn = t.groupName + "." + name
	}
	return &teeHandler{
		hub:       t.hub,
		inner:     t.inner.WithGroup(name),
		preAttrs:  t.preAttrs,
		groupName: gn,
	}
}
