package supervisor

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	"github.com/zzzz0317/vowifigw/internal/hal"
	halmgr "github.com/zzzz0317/vowifigw/internal/hal/manager"
	"github.com/zzzz0317/vowifigw/internal/hal/usim"
	"github.com/zzzz0317/vowifigw/internal/logging"
)

// LinePhase represents the unified high-level state of a SIM line.
type LinePhase string

const (
	PhaseStopped        LinePhase = "STOPPED"
	PhaseNoCard         LinePhase = "NO_CARD"
	PhasePINProblem     LinePhase = "PIN_PROBLEM"
	PhaseEPDGUnresolved LinePhase = "EPDG_UNRESOLVED"
	PhaseTunnelSetup    LinePhase = "TUNNEL_SETUP"
	PhaseTunnelUp       LinePhase = "TUNNEL_UP"
	PhaseRegistering    LinePhase = "REGISTERING"
	PhaseRegistered     LinePhase = "OK"
	PhaseError          LinePhase = "ERROR"
)

// LineStatus aggregates card binding, tunnel state, IMS state, and retry counters for WebUI/API.
type LineStatus struct {
	LineID       string              `json:"line_id"`
	Name         string              `json:"name"`
	ICCID        string              `json:"iccid"`
	IMSI         string              `json:"imsi"`
	MSISDN       string              `json:"msisdn,omitempty"`
	USBPortPath  string              `json:"usb_port_path,omitempty"`
	Phase        LinePhase           `json:"phase"`
	ReasonCode   string              `json:"reason_code,omitempty"`
	ReasonText   string              `json:"reason_text,omitempty"`
	RetryCount   int                 `json:"retry_count"`
	MaxRetries   int                 `json:"max_retries"`
	Tunnel       epdg.StatusSnapshot `json:"tunnel"`
	IMSRegistered bool               `json:"ims_registered"`
	UpdatedAt    time.Time           `json:"updated_at"`
}

// OnLineHook allows higher layers (M3 IMS SIP UA / SMS) to attach onto a Worker's VirtualNIC once TUNNEL_UP is reached.
type OnLineHook interface {
	OnTunnelUp(ctx context.Context, line config.LineConfig, auth hal.Authenticator, tun *epdg.Tunnel, updateIMS func(registered bool, msisdn, errReason string))
	OnTunnelDown(lineID string)
}

// SimLineWorker manages the completely isolated lifecycle of ONE SIM card.
// Any network timeout, DNS failure, PIN error, or card unplug on this worker NEVER blocks other workers!
type SimLineWorker struct {
	mu         sync.RWMutex
	line       config.LineConfig
	epdgCfg    config.EPDGConfig
	epdgCfgFn  func() config.EPDGConfig
	halMgr     *halmgr.Manager
	logHub     *logging.Hub
	logger     *slog.Logger
	hook       OnLineHook
	onStatus   func(LineStatus)

	status             LineStatus
	cancelFn           context.CancelFunc
	doneCh             chan struct{}
	activeTun          *epdg.Tunnel
	wakeCh             chan struct{}
	unplugged          bool
	stopping           bool
	noCardPollInterval time.Duration
}

func NewSimLineWorker(
	line config.LineConfig,
	epdgCfg config.EPDGConfig,
	halMgr *halmgr.Manager,
	logHub *logging.Hub,
	hook OnLineHook,
	onStatus func(LineStatus),
) *SimLineWorker {
	logger := logHub.ForLine("supervisor.worker", line.ID, line.USBPortPath, line.ICCID, line.IMSI)
	w := &SimLineWorker{
		line:               line,
		epdgCfg:            epdgCfg,
		halMgr:             halMgr,
		logHub:             logHub,
		logger:             logger,
		hook:               hook,
		onStatus:           onStatus,
		wakeCh:             make(chan struct{}, 1),
		noCardPollInterval: 3 * time.Second,
		status: LineStatus{
			LineID:      line.ID,
			Name:        line.Name,
			ICCID:       line.ICCID,
			IMSI:        line.IMSI,
			MSISDN:      line.MSISDN,
			USBPortPath: line.USBPortPath,
			Phase:       PhaseStopped,
			MaxRetries:  max(1, epdgCfg.Retry.MaxAttempts),
			UpdatedAt:   time.Now().UTC(),
		},
	}
	return w
}

func (w *SimLineWorker) Start(parentCtx context.Context) {
	w.mu.Lock()
	if w.cancelFn != nil {
		w.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(parentCtx)
	w.cancelFn = cancel
	w.stopping = false
	done := make(chan struct{})
	w.doneCh = done
	w.mu.Unlock()

	go w.runLoop(ctx, done)
}

// Stop tears down the worker and gracefully sends IKE DELETE / SIP De-REGISTER within timeout.
func (w *SimLineWorker) Stop() {
	w.mu.Lock()
	cancel := w.cancelFn
	done := w.doneCh
	tun := w.activeTun
	w.cancelFn = nil
	w.unplugged = false
	w.stopping = true
	w.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if tun != nil {
		_ = tun.Close()
	}
	if done != nil {
		<-done
	}
	w.mu.Lock()
	w.stopping = false
	w.status.Phase = PhaseStopped
	w.status.ReasonCode = "stopped"
	w.status.ReasonText = "Stopped by user or shutdown"
	w.status.IMSRegistered = false
	w.status.UpdatedAt = time.Now().UTC()
	snap := w.status
	w.mu.Unlock()
	if w.onStatus != nil {
		w.onStatus(snap)
	}
}

func (w *SimLineWorker) isRunning() bool {
	w.mu.RLock()
	running := w.cancelFn != nil
	w.mu.RUnlock()
	return running
}

func (w *SimLineWorker) Wake() {
	if w.wakeCh == nil {
		return
	}
	select {
	case w.wakeCh <- struct{}{}:
	default:
	}
}

func (w *SimLineWorker) waitWakeOrTimer(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-w.wakeCh:
		return ctx.Err() == nil
	case <-t.C:
		return true
	}
}

func (w *SimLineWorker) setNoCardStatus(reasonText string) {
	var snap LineStatus
	changed := false
	w.mu.Lock()
	if w.stopping {
		w.mu.Unlock()
		return
	}
	if w.status.Phase != PhaseNoCard ||
		w.status.ReasonCode != "no_card" ||
		w.status.ReasonText != reasonText ||
		w.status.IMSRegistered {
		w.status.Phase = PhaseNoCard
		w.status.ReasonCode = "no_card"
		w.status.ReasonText = reasonText
		w.status.IMSRegistered = false
		w.status.UpdatedAt = time.Now().UTC()
		snap = w.status
		changed = true
	}
	w.mu.Unlock()
	if changed && w.onStatus != nil {
		w.onStatus(snap)
	}
}

// NotifyUnplugged tears down the active tunnel immediately without terminating runLoop,
// keeping the worker alive to auto-reconnect as soon as the SIM or USB reader returns.
func (w *SimLineWorker) NotifyUnplugged() {
	w.mu.Lock()
	if w.cancelFn == nil {
		w.mu.Unlock()
		return
	}
	w.unplugged = true
	tun := w.activeTun
	w.mu.Unlock()

	w.logger.Warn("physical SIM/reader unplugged — tearing down affected line and waiting for hotplug reconnect (other SIMs unaffected)")
	w.setNoCardStatus("SIM card or USB reader unplugged")
	if tun != nil {
		_ = tun.Close()
	}
	w.Wake()
}

func (w *SimLineWorker) matchesHALEvent(st LineStatus, ev halmgr.Event) bool {
	w.mu.RLock()
	lineICCID := w.line.ICCID
	linePort := w.line.USBPortPath
	w.mu.RUnlock()

	if ev.Identity.ICCID != "" && lineICCID != "" {
		return lineICCID == ev.Identity.ICCID
	}
	return ev.Identity.USBPortPath != "" &&
		(st.USBPortPath == ev.Identity.USBPortPath || linePort == ev.Identity.USBPortPath)
}

func (w *SimLineWorker) Status() LineStatus {
	w.mu.RLock()
	defer w.mu.RUnlock()
	st := w.status
	if w.activeTun != nil {
		st.Tunnel = w.activeTun.Status()
	}
	return st
}

func (w *SimLineWorker) Tunnel() *epdg.Tunnel {
	w.mu.RLock()
	defer w.mu.RUnlock()
	return w.activeTun
}

func (w *SimLineWorker) setStatus(mut func(*LineStatus)) {
	w.mu.Lock()
	if w.stopping {
		w.mu.Unlock()
		return
	}
	mut(&w.status)
	w.status.UpdatedAt = time.Now().UTC()
	snap := w.status
	w.mu.Unlock()
	if w.onStatus != nil {
		w.onStatus(snap)
	}
}

func (w *SimLineWorker) resolveAuthenticator() (hal.Authenticator, error) {
	if w.line.SoftUSIM != nil && w.line.SoftUSIM.Ki != "" {
		return usim.NewSoftMilenage(w.line.IMSI, w.line.SoftUSIM.Ki, w.line.SoftUSIM.OPc, w.line.SoftUSIM.OP)
	}
	if w.halMgr == nil {
		return nil, hal.ErrNoCard
	}
	if act, err := w.halMgr.ResolveActor(w.line.ICCID, w.line.USBPortPath); err != nil {
		return nil, err
	} else {
		// Dynamically update physical USB port path if user moved SIM to another reader slot!
		id := act.Identity()
		if id.USBPortPath != "" && id.USBPortPath != w.line.USBPortPath {
			w.logger.Info("SIM card detected in a new USB reader slot (following by ICCID)",
				slog.String("old_port", w.line.USBPortPath),
				slog.String("new_port", id.USBPortPath),
			)
			w.mu.Lock()
			w.line.USBPortPath = id.USBPortPath
			w.status.USBPortPath = id.USBPortPath
			w.mu.Unlock()
		}
	}
	return w.halMgr.NewAuthenticator(w.line.IMSI, w.line.ICCID, w.line.USBPortPath, w.line.PIN), nil
}

func (w *SimLineWorker) runLoop(ctx context.Context, done chan struct{}) {
	defer func() {
		w.mu.Lock()
		if w.doneCh == done {
			w.cancelFn = nil
		}
		w.mu.Unlock()
		close(done)
	}()

	maxAttempts := max(1, w.epdgCfg.Retry.MaxAttempts)
	baseWait := w.epdgCfg.Retry.BaseInterval
	if baseWait <= 0 {
		baseWait = 10 * time.Second
	}
	maxWait := w.epdgCfg.Retry.MaxInterval
	if maxWait < baseWait {
		maxWait = 120 * time.Second
	}
	pollInterval := w.noCardPollInterval
	if pollInterval <= 0 {
		pollInterval = 3 * time.Second
	}

	attempt := 0
	for {
		if ctx.Err() != nil {
			return
		}
		if w.epdgCfgFn != nil {
			freshEPDG := w.epdgCfgFn()
			w.mu.Lock()
			w.epdgCfg = freshEPDG
			w.mu.Unlock()
		}
		w.mu.RLock()
		curEPDG := w.epdgCfg
		w.mu.RUnlock()

		// Drain any pending wake signal before probing so an insert event arriving
		// after resolveAuthenticator() fails is never lost.
		select {
		case <-w.wakeCh:
		default:
		}

		auth, err := w.resolveAuthenticator()
		if err != nil {
			if errors.Is(err, hal.ErrCardIdentityChange) {
				w.setStatus(func(s *LineStatus) {
					s.Phase = PhaseError
					s.ReasonCode = "card_mismatch"
					s.ReasonText = err.Error()
				})
				return
			}
			w.mu.RLock()
			unplugged := w.unplugged
			w.mu.RUnlock()
			reasonText := "SIM card not present in any connected reader"
			if unplugged {
				reasonText = "SIM card or USB reader unplugged"
			}
			w.setNoCardStatus(reasonText)
			attempt = 0
			if !w.waitWakeOrTimer(ctx, pollInterval) {
				return
			}
			continue
		}

		w.mu.Lock()
		if w.unplugged {
			w.unplugged = false
			attempt = 0
		}
		w.mu.Unlock()

		attempt++
		tunLogger := w.logHub.ForLine("epdg.tunnel", w.line.ID, w.line.USBPortPath, w.line.ICCID, w.line.IMSI)
		var tun *epdg.Tunnel
		tun = epdg.NewTunnel(epdg.TunnelOptions{
			Line:   w.line,
			Global: curEPDG,
			Auth:   auth,
			Logger: tunLogger,
			OnState: func(ts epdg.StatusSnapshot) {
				w.onTunnelSnapshot(ctx, auth, tun, ts, attempt)
			},
		})

		w.mu.Lock()
		w.activeTun = tun
		w.mu.Unlock()

		w.logger.Info("starting VoWiFi line attach attempt", slog.Int("attempt", attempt), slog.Int("max", maxAttempts))
		err = tun.EstablishAndServe(ctx)

		if w.hook != nil {
			w.hook.OnTunnelDown(w.line.ID)
		}
		_ = tun.Close()
		w.mu.Lock()
		w.activeTun = nil
		w.mu.Unlock()

		if ctx.Err() != nil {
			return
		}

		cardMissing := errors.Is(err, hal.ErrNoCard) || errors.Is(err, hal.ErrReaderNotFound)
		w.mu.RLock()
		if w.unplugged {
			cardMissing = true
		}
		w.mu.RUnlock()
		if !cardMissing && err != nil {
			if _, rerr := w.resolveAuthenticator(); errors.Is(rerr, hal.ErrNoCard) || errors.Is(rerr, hal.ErrReaderNotFound) {
				cardMissing = true
			}
		}
		if cardMissing {
			w.mu.Lock()
			w.unplugged = true
			w.mu.Unlock()
			attempt = 0
			w.setNoCardStatus("SIM card or USB reader unplugged")
			continue
		}

		// Reset retry counter if tunnel had actually reached CONNECTED before dropping!
		lastSnap := tun.Status()
		if lastSnap.EstablishedAt != nil {
			attempt = 0
		}

		// Permanent faults (PIN wrong / blocked / card mismatch / carrier auth reject): freeze immediately to protect SIM!
		if errors.Is(err, hal.ErrPINRequired) || errors.Is(err, hal.ErrPINWrong) || errors.Is(err, hal.ErrPINBlocked) {
			w.setStatus(func(s *LineStatus) {
				s.Phase = PhasePINProblem
				s.ReasonCode = "pin_error"
				s.ReasonText = err.Error()
			})
			w.logger.Error("halting worker on PIN error to protect SIM from PUK lock", slog.String("err", err.Error()))
			return
		}
		if lastSnap.ReasonCode == "proxy_config_error" {
			w.setStatus(func(s *LineStatus) {
				s.Phase = PhaseError
				s.ReasonCode = lastSnap.ReasonCode
				s.ReasonText = lastSnap.ReasonText
				s.RetryCount = attempt
			})
			w.logger.Error("halting worker on invalid SOCKS5 proxy configuration", slog.String("err", lastSnap.ReasonText))
			return
		}
		if lastSnap.ReasonCode == "tunnel_not_authorized" || lastSnap.ReasonCode == "tunnel_sim_auth" {
			if attempt >= maxAttempts {
				w.setStatus(func(s *LineStatus) {
					s.Phase = PhaseError
					s.ReasonCode = lastSnap.ReasonCode
					s.ReasonText = lastSnap.ReasonText
					s.RetryCount = attempt
				})
				return
			}
		}

		if attempt >= maxAttempts && !w.epdgCfg.Retry.AutoRecoverNetwork {
			w.setStatus(func(s *LineStatus) {
				s.Phase = PhaseError
				s.ReasonCode = lastSnap.ReasonCode
				s.ReasonText = fmt.Sprintf("stopped after %d failed attempts: %v", attempt, err)
				s.RetryCount = attempt
			})
			return
		}

		backoff := computeRetryBackoff(baseWait, maxWait, attempt)
		w.logger.Warn("tunnel exited, scheduling isolated retry",
			slog.Duration("backoff", backoff),
			slog.String("reason", lastSnap.ReasonCode),
		)
		if !w.waitWakeOrTimer(ctx, backoff) {
			return
		}
	}
}

func computeRetryBackoff(baseWait, maxWait time.Duration, attempt int) time.Duration {
	shift := max(0, min(attempt-1, 4))
	backoff := baseWait * time.Duration(1<<shift)
	if backoff > maxWait {
		backoff = maxWait
	}
	return backoff
}

func (w *SimLineWorker) onTunnelSnapshot(ctx context.Context, auth hal.Authenticator, tun *epdg.Tunnel, ts epdg.StatusSnapshot, attempt int) {
	w.setStatus(func(s *LineStatus) {
		s.Tunnel = ts
		s.RetryCount = attempt
		switch ts.State {
		case epdg.StateResolving, epdg.StateConnecting:
			s.Phase = PhaseTunnelSetup
			s.ReasonCode = "tunnel_setup"
			s.ReasonText = "Establishing ePDG IKEv2/IPsec tunnel..."
		case epdg.StateConnected:
			if w.hook == nil {
				s.Phase = PhaseTunnelUp
				s.ReasonCode = "tunnel_up"
				s.ReasonText = "ePDG IPsec tunnel established"
			} else if !s.IMSRegistered {
				s.Phase = PhaseRegistering
				s.ReasonCode = "registering"
				s.ReasonText = "Tunnel up — registering to carrier IMS..."
			}
		case epdg.StateDown:
			if w.unplugged {
				s.Phase = PhaseNoCard
				s.ReasonCode = "no_card"
				s.ReasonText = "SIM card or USB reader unplugged"
				s.IMSRegistered = false
				return
			}
			if ts.ReasonCode == "proxy_config_error" {
				s.Phase = PhaseError
			} else if ts.ReasonCode == "epdg_unresolved" {
				s.Phase = PhaseEPDGUnresolved
			} else if s.Phase != PhaseStopped && s.Phase != PhasePINProblem {
				s.Phase = PhaseTunnelSetup
			}
			if ts.ReasonCode == "" || ts.ReasonCode == "ok" {
				if s.ReasonCode == "" || s.ReasonCode == "ok" || s.ReasonCode == "registering" || s.ReasonCode == "tunnel_up" || s.ReasonCode == "tunnel_setup" {
					s.ReasonCode = "tunnel_closed"
					s.ReasonText = "ePDG tunnel closed for reconnect"
				}
			} else {
				s.ReasonCode = ts.ReasonCode
				s.ReasonText = ts.ReasonText
			}
			s.IMSRegistered = false
		}
	})

	if ts.State == epdg.StateConnected && w.hook != nil && tun != nil {
		go w.hook.OnTunnelUp(ctx, w.line, auth, tun, func(registered bool, msisdn, errReason string) {
			w.setStatus(func(s *LineStatus) {
				s.IMSRegistered = registered
				if msisdn != "" {
					s.MSISDN = msisdn
				}
				if registered {
					s.Phase = PhaseRegistered
					s.ReasonCode = "ok"
					s.ReasonText = "VoWiFi IMS registered & ready"
					s.RetryCount = 0
				} else if errReason != "" {
					w.logger.Warn("IMS registration state dropped to error/registering while tunnel is up",
						slog.String("err", errReason),
					)
					s.Phase = PhaseRegistering
					s.ReasonCode = "ims_reg_error"
					s.ReasonText = errReason
				}
			})
		})
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Manager coordinates multiple concurrent SimLineWorkers and routes HAL hotplug events cleanly.
type Manager struct {
	mu        sync.RWMutex
	baseCtx   context.Context
	cfgMgr    *config.Manager
	halMgr    *halmgr.Manager
	logHub    *logging.Hub
	hook      OnLineHook
	workers   map[string]*SimLineWorker
	listeners []func(LineStatus)
	startedAt time.Time
}

func NewManager(baseCtx context.Context, cfgMgr *config.Manager, halMgr *halmgr.Manager, logHub *logging.Hub, hook OnLineHook) *Manager {
	m := &Manager{
		baseCtx:   baseCtx,
		cfgMgr:    cfgMgr,
		halMgr:    halMgr,
		logHub:    logHub,
		hook:      hook,
		workers:   make(map[string]*SimLineWorker),
		startedAt: time.Now().UTC(),
	}
	if halMgr != nil {
		halMgr.OnEvent(m.handleHALEvent)
	}
	return m
}

// StartedAt returns the UTC timestamp when this supervisor Manager was created.
func (m *Manager) StartedAt() time.Time {
	m.mu.RLock()
	ts := m.startedAt
	m.mu.RUnlock()
	if ts.IsZero() {
		return time.Now().UTC()
	}
	return ts
}

func (m *Manager) OnLineStatus(cb func(LineStatus)) {
	m.mu.Lock()
	m.listeners = append(m.listeners, cb)
	m.mu.Unlock()
}

func (m *Manager) emitStatus(st LineStatus) {
	m.mu.RLock()
	cbs := make([]func(LineStatus), len(m.listeners))
	copy(cbs, m.listeners)
	m.mu.RUnlock()
	for _, cb := range cbs {
		cb(st)
	}
}

// StartAllEnabled launches isolated workers in parallel for every enabled line in config.
func (m *Manager) StartAllEnabled() {
	snap := m.cfgMgr.Snapshot()
	for _, line := range snap.Lines {
		if line.Enabled {
			_ = m.StartLine(line.ID)
		}
	}
}

func (m *Manager) StartLine(lineID string) error {
	line, ok := m.cfgMgr.GetLine(lineID)
	if !ok {
		return fmt.Errorf("line %s not found", lineID)
	}
	epdgCfg := m.cfgMgr.Snapshot().EPDG

	m.mu.Lock()
	if old, exists := m.workers[lineID]; exists {
		m.mu.Unlock()
		old.Stop()
		m.mu.Lock()
	}
	w := NewSimLineWorker(line, epdgCfg, m.halMgr, m.logHub, m.hook, m.emitStatus)
	w.epdgCfgFn = func() config.EPDGConfig {
		return m.cfgMgr.Snapshot().EPDG
	}
	m.workers[lineID] = w
	m.mu.Unlock()

	w.Start(m.baseCtx)
	return nil
}

func (m *Manager) StopLine(lineID string) error {
	m.mu.Lock()
	w, ok := m.workers[lineID]
	m.mu.Unlock()
	if !ok {
		return nil
	}
	w.Stop()
	return nil
}

// ShutdownAll stops all running SIM workers concurrently (sending IKE DELETEs in parallel!) for fast graceful exit.
func (m *Manager) ShutdownAll() {
	m.mu.Lock()
	list := make([]*SimLineWorker, 0, len(m.workers))
	for _, w := range m.workers {
		list = append(list, w)
	}
	m.mu.Unlock()

	var wg sync.WaitGroup
	for _, w := range list {
		wg.Add(1)
		go func(worker *SimLineWorker) {
			defer wg.Done()
			worker.Stop()
		}(w)
	}
	wg.Wait()
}

func (m *Manager) ListStatuses() []LineStatus {
	snap := m.cfgMgr.Snapshot()
	m.mu.RLock()
	defer m.mu.RUnlock()

	fallbackAt := m.startedAt
	if fallbackAt.IsZero() {
		fallbackAt = time.Now().UTC()
	}
	out := make([]LineStatus, 0, len(snap.Lines))
	for _, l := range snap.Lines {
		if w, ok := m.workers[l.ID]; ok {
			st := w.Status()
			if l.Name != "" {
				st.Name = l.Name
			}
			out = append(out, st)
		} else {
			out = append(out, LineStatus{
				LineID:      l.ID,
				Name:        l.Name,
				ICCID:       l.ICCID,
				IMSI:        l.IMSI,
				MSISDN:      l.MSISDN,
				USBPortPath: l.USBPortPath,
				Phase:       PhaseStopped,
				UpdatedAt:   fallbackAt,
			})
		}
	}
	return out
}

func (m *Manager) handleHALEvent(ev halmgr.Event) {
	switch ev.Type {
	case halmgr.EventCardRemoved, halmgr.EventReaderRemoved:
		// If a card/reader was physically unplugged, tear down ONLY matching active workers
		// while keeping their runLoops alive to wait for hotplug reinsertion.
		m.mu.RLock()
		var targets []*SimLineWorker
		for _, w := range m.workers {
			st := w.Status()
			if st.Phase == PhaseStopped {
				continue
			}
			if w.matchesHALEvent(st, ev) {
				targets = append(targets, w)
			}
		}
		m.mu.RUnlock()

		for _, target := range targets {
			target.NotifyUnplugged()
		}

	case halmgr.EventCardInserted, halmgr.EventCardUpdated, halmgr.EventReaderAdded:
		type matchItem struct {
			worker *SimLineWorker
			status LineStatus
		}
		m.mu.RLock()
		var targets []matchItem
		for _, w := range m.workers {
			st := w.Status()
			if w.matchesHALEvent(st, ev) {
				targets = append(targets, matchItem{worker: w, status: st})
			}
		}
		m.mu.RUnlock()

		for _, item := range targets {
			if item.worker.isRunning() {
				item.worker.Wake()
				continue
			}
			if (ev.Type == halmgr.EventCardInserted || ev.Type == halmgr.EventCardUpdated) &&
				ev.Identity.Present &&
				item.status.Phase != PhaseStopped &&
				item.status.Phase != PhasePINProblem &&
				item.status.ReasonCode != "card_mismatch" &&
				item.status.ReasonCode != "proxy_config_error" {
				if line, ok := m.cfgMgr.GetLine(item.status.LineID); !ok || !line.Enabled {
					continue
				}
				item.worker.Start(m.baseCtx)
			}
		}
	}
}
