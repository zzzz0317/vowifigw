package manager

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zzzz0317/vowifigw/internal/hal"
	"github.com/zzzz0317/vowifigw/internal/hal/usim"
)

// TxFunc executes a sequence of APDU operations atomically inside the ReaderActor's dedicated goroutine.
// No other goroutine can interleave APDUs while a TxFunc runs!
type TxFunc func(ctx context.Context, sess hal.CardSession) error

type actorSessionState struct {
	epoch       uint64
	iccid       string
	usimAID     string
	adfSelected bool
	pinVerified bool
	pinEnabled  bool
}

type stateTxFunc func(ctx context.Context, sess hal.CardSession, st *actorSessionState) error

type txRequest struct {
	ctx         context.Context
	idempotent  bool
	dropSession bool
	fn          stateTxFunc
	done        chan error
}

// ReaderActor owns exclusive access to a single physical smartcard reader slot.
type ReaderActor struct {
	desc      hal.ReaderDescriptor
	backend   hal.Backend
	logger    *slog.Logger
	minTries  int
	queue     chan txRequest
	stopCh    chan struct{}
	stoppedCh chan struct{}

	mu       sync.RWMutex
	identity hal.SIMIdentity
}

func newReaderActor(desc hal.ReaderDescriptor, backend hal.Backend, logger *slog.Logger, minTries int) *ReaderActor {
	a := &ReaderActor{
		desc:      desc,
		backend:   backend,
		logger:    logger.With(slog.String("slot", desc.ID), slog.String("usb_port", desc.USBPortPath)),
		minTries:  minTries,
		queue:     make(chan txRequest, 32),
		stopCh:    make(chan struct{}),
		stoppedCh: make(chan struct{}),
		identity: hal.SIMIdentity{
			ReaderID:    desc.ID,
			ReaderName:  desc.Name,
			USBPortPath: desc.USBPortPath,
			Backend:     desc.Backend,
			Present:     desc.CardPresent,
			ATRHex:      desc.ATRHex,
		},
	}
	go a.loop()
	return a
}

func isLogicalCardError(err error) bool {
	if err == nil {
		return true
	}
	var swErr *hal.SWError
	if errors.As(err, &swErr) {
		return true
	}
	return errors.Is(err, hal.ErrPINRequired) ||
		errors.Is(err, hal.ErrPINWrong) ||
		errors.Is(err, hal.ErrPINBlocked) ||
		errors.Is(err, hal.ErrAuthSyncFailure) ||
		errors.Is(err, hal.ErrCardIdentityChange) ||
		errors.Is(err, hal.ErrNoCard) ||
		errors.Is(err, hal.ErrReaderNotFound) ||
		errors.Is(err, hal.ErrReaderBusy) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

// shouldDropSessionOnError reports whether the cached card session is no longer
// usable and must be discarded so the next transaction reconnects/powers on the card.
func shouldDropSessionOnError(err error) bool {
	return errors.Is(err, hal.ErrNoCard) ||
		errors.Is(err, hal.ErrReaderNotFound) ||
		errors.Is(err, hal.ErrReaderBusy) ||
		errors.Is(err, hal.ErrCardIdentityChange)
}

func sessionEpoch(sess hal.CardSession) uint64 {
	if rs, ok := sess.(hal.ResettableSession); ok {
		return rs.Epoch()
	}
	return 0
}

func (a *ReaderActor) loop() {
	defer close(a.stoppedCh)
	var sess hal.CardSession
	var state actorSessionState
	defer func() {
		if sess != nil {
			_ = sess.Disconnect()
		}
	}()

	for {
		select {
		case <-a.stopCh:
			return
		case req := <-a.queue:
			if req.dropSession {
				if sess != nil {
					_ = sess.Disconnect()
					sess = nil
				}
				state = actorSessionState{}
				req.done <- nil
				continue
			}
			if req.ctx.Err() != nil {
				req.done <- req.ctx.Err()
				continue
			}
			if sess == nil {
				var err error
				sess, err = a.backend.Connect(req.ctx, a.desc.ID)
				if err != nil {
					req.done <- err
					continue
				}
				state = actorSessionState{epoch: sessionEpoch(sess)}
			}
			var rs hal.ResettableSession
			if r, ok := sess.(hal.ResettableSession); ok {
				rs = r
				if rs.NeedsReset() {
					if rerr := rs.Reset(req.ctx); rerr != nil {
						_ = sess.Disconnect()
						sess = nil
						state = actorSessionState{}
						sess, rerr = a.backend.Connect(req.ctx, a.desc.ID)
						if rerr != nil {
							req.done <- rerr
							continue
						}
						rs, _ = sess.(hal.ResettableSession)
					}
				}
				if rs != nil && rs.Epoch() != state.epoch {
					state = actorSessionState{epoch: rs.Epoch()}
				}
			}

			if rs != nil {
				rs.BeginTx()
			}
			err := req.fn(req.ctx, sess, &state)
			if rs != nil {
				rs.EndTx()
			}

			if err != nil && shouldDropSessionOnError(err) {
				// Card was removed (or the reader vanished/identity changed): tear down
				// the stale session so a reinserted card always starts from a fresh power-on.
				if sess != nil {
					_ = sess.Disconnect()
					sess = nil
				}
				state = actorSessionState{}
			} else if err != nil && !isLogicalCardError(err) {
				state = actorSessionState{}
				if req.idempotent && req.ctx.Err() == nil {
					a.logger.Warn("card transport error, resetting card session and retrying once", slog.String("err", err.Error()))
					var rerr error
					if rs != nil {
						rerr = rs.Reset(req.ctx)
					} else {
						rerr = fmt.Errorf("session not resettable")
					}
					if rerr != nil {
						_ = sess.Disconnect()
						sess = nil
						time.Sleep(40 * time.Millisecond)
						sess, rerr = a.backend.Connect(req.ctx, a.desc.ID)
						if rerr == nil {
							rs, _ = sess.(hal.ResettableSession)
						} else {
							rs = nil
						}
					}
					if rerr == nil && sess != nil {
						state = actorSessionState{epoch: sessionEpoch(sess)}
						if rs != nil {
							rs.BeginTx()
						}
						err = req.fn(req.ctx, sess, &state)
						if rs != nil {
							rs.EndTx()
						}
					}
				}
				if err != nil && !isLogicalCardError(err) {
					// On unrecovered transport-level failure, drop session so next tx reconnects cleanly.
					if sess != nil {
						_ = sess.Disconnect()
						sess = nil
					}
					state = actorSessionState{}
				}
			}
			req.done <- err
		}
	}
}

// ExecuteWithState submits a transaction closure with access to per-power-epoch USIM/PIN state.
// When idempotent is true, a transport-level failure triggers a single cold reset and retry.
func (a *ReaderActor) ExecuteWithState(ctx context.Context, idempotent bool, fn stateTxFunc) error {
	req := txRequest{
		ctx:        ctx,
		idempotent: idempotent,
		fn:         fn,
		done:       make(chan error, 1),
	}
	select {
	case <-a.stopCh:
		return hal.ErrReaderNotFound
	case <-ctx.Done():
		return ctx.Err()
	case a.queue <- req:
	}

	select {
	case <-a.stopCh:
		return hal.ErrReaderNotFound
	case <-ctx.Done():
		return ctx.Err()
	case err := <-req.done:
		return err
	}
}

// Execute submits an atomic APDU transaction closure to this reader's serialized queue.
func (a *ReaderActor) Execute(ctx context.Context, fn TxFunc) error {
	return a.ExecuteWithState(ctx, false, func(txCtx context.Context, sess hal.CardSession, st *actorSessionState) error {
		defer func() {
			st.adfSelected = false
		}()
		return fn(txCtx, sess)
	})
}

// DropSession closes and forgets any cached card session without stopping the actor.
// It is used when hardware polling observes that the card was removed or replaced,
// guaranteeing that the next transaction performs a fresh power-on/ATR probe.
func (a *ReaderActor) DropSession(ctx context.Context) error {
	req := txRequest{
		ctx:         ctx,
		dropSession: true,
		done:        make(chan error, 1),
	}
	select {
	case <-a.stopCh:
		return hal.ErrReaderNotFound
	case <-ctx.Done():
		return ctx.Err()
	case a.queue <- req:
	}

	select {
	case <-a.stopCh:
		return hal.ErrReaderNotFound
	case <-ctx.Done():
		return ctx.Err()
	case err := <-req.done:
		return err
	}
}

func (a *ReaderActor) Stop() {
	select {
	case <-a.stopCh:
		return
	default:
		close(a.stopCh)
		<-a.stoppedCh
	}
}

func (a *ReaderActor) Identity() hal.SIMIdentity {
	a.mu.RLock()
	defer a.mu.RUnlock()
	return a.identity
}

func (a *ReaderActor) setIdentity(id hal.SIMIdentity) {
	a.mu.Lock()
	a.identity = id
	a.mu.Unlock()
}

// EventType describes reader/card lifecycle transitions.
type EventType string

const (
	EventReaderAdded   EventType = "reader_added"
	EventReaderRemoved EventType = "reader_removed"
	EventCardInserted  EventType = "card_inserted"
	EventCardRemoved   EventType = "card_removed"
	EventCardUpdated   EventType = "card_updated"
)

type Event struct {
	Type     EventType       `json:"type"`
	ReaderID string          `json:"reader_id"`
	Identity hal.SIMIdentity `json:"identity"`
}

// Manager coordinates backends, hotplug discovery, per-reader actors, and ICCID/USB-port SIM resolution.
type Manager struct {
	mu           sync.RWMutex
	scanMu       sync.Mutex
	backend      hal.Backend
	logger       *slog.Logger
	pollInterval time.Duration
	minPINTries  int
	actors       map[string]*ReaderActor
	listeners    []func(Event)
	initScanOnce sync.Once
	initScanDone chan struct{}
}

func New(backend hal.Backend, logger *slog.Logger, pollInterval time.Duration, minPINTries int) *Manager {
	if logger == nil {
		logger = slog.Default()
	}
	if minPINTries < 1 {
		minPINTries = 2
	}
	return &Manager{
		backend:      backend,
		logger:       logger,
		pollInterval: pollInterval,
		minPINTries:  minPINTries,
		actors:       make(map[string]*ReaderActor),
		initScanDone: make(chan struct{}),
	}
}

// WaitInitialScan blocks until the first ScanOnce completes or ctx is cancelled.
func (m *Manager) WaitInitialScan(ctx context.Context) bool {
	select {
	case <-m.initScanDone:
		return true
	case <-ctx.Done():
		return false
	}
}

func (m *Manager) OnEvent(cb func(Event)) {
	m.mu.Lock()
	m.listeners = append(m.listeners, cb)
	m.mu.Unlock()
}

func (m *Manager) emit(ev Event) {
	m.mu.RLock()
	cbs := make([]func(Event), len(m.listeners))
	copy(cbs, m.listeners)
	m.mu.RUnlock()
	for _, cb := range cbs {
		cb(ev)
	}
}

// ScanOnce performs an immediate reader & card presence scan, probing newly inserted cards for ICCID/USIM identity.
func (m *Manager) ScanOnce(ctx context.Context) ([]hal.SIMIdentity, error) {
	defer m.initScanOnce.Do(func() { close(m.initScanDone) })
	// Serialize scans so periodic polling, netlink hotplug events and the manual
	// "scan bus" action cannot race and emit contradictory insert/remove events.
	m.scanMu.Lock()
	defer m.scanMu.Unlock()

	descs, err := m.backend.ListReaders(ctx)
	if err != nil {
		return nil, err
	}

	seen := make(map[string]hal.ReaderDescriptor, len(descs))
	for _, d := range descs {
		seen[d.ID] = d
	}

	// 1. Reap unplugged readers (or readers that re-enumerated on the same port)
	var removed []*ReaderActor
	m.mu.Lock()
	for id, act := range m.actors {
		next, ok := seen[id]
		reEnumerated := ok &&
			act.desc.DeviceInstance != "" &&
			next.DeviceInstance != "" &&
			act.desc.DeviceInstance != next.DeviceInstance
		if !ok || reEnumerated {
			removed = append(removed, act)
			delete(m.actors, id)
		}
	}
	m.mu.Unlock()

	for _, act := range removed {
		prev := act.Identity()
		act.Stop()
		m.logger.Info("smartcard reader unplugged", slog.String("slot", act.desc.ID))
		m.emit(Event{Type: EventReaderRemoved, ReaderID: act.desc.ID, Identity: prev})
	}

	// 2. Add new readers or handle card insert/remove transitions
	for _, d := range descs {
		m.mu.Lock()
		act, exists := m.actors[d.ID]
		if !exists {
			act = newReaderActor(d, m.backend, m.logger, m.minPINTries)
			m.actors[d.ID] = act
		}
		m.mu.Unlock()

		if !exists {
			m.logger.Info("smartcard reader detected",
				slog.String("slot", d.ID),
				slog.String("name", d.Name),
				slog.String("backend", d.Backend),
				slog.Bool("card_present", d.CardPresent),
			)
			m.emit(Event{Type: EventReaderAdded, ReaderID: d.ID, Identity: act.Identity()})
			if d.CardPresent {
				id := m.probeReader(ctx, act, "")
				m.emit(Event{Type: EventCardInserted, ReaderID: d.ID, Identity: id})
			}
			continue
		}

		prev := act.Identity()
		if !prev.Present && d.CardPresent {
			id := m.probeReader(ctx, act, "")
			m.logger.Info("SIM card inserted",
				slog.String("slot", d.ID),
				slog.String("iccid", id.ICCID),
				slog.String("imsi", id.IMSI),
			)
			m.emit(Event{Type: EventCardInserted, ReaderID: d.ID, Identity: id})
		} else if prev.Present && !d.CardPresent {
			// Drop the powered card session as soon as removal is observed; otherwise
			// a subsequent reinsertion would reuse a stale handle / stale ATR state.
			if derr := act.DropSession(ctx); derr != nil {
				m.logger.Debug("failed to drop session after card removal",
					slog.String("slot", d.ID), slog.String("err", derr.Error()))
			}
			empty := hal.SIMIdentity{
				ReaderID:    d.ID,
				ReaderName:  d.Name,
				USBPortPath: d.USBPortPath,
				Backend:     d.Backend,
				Present:     false,
				ProbedAt:    time.Now().UTC(),
			}
			act.setIdentity(empty)
			m.logger.Warn("SIM card removed", slog.String("slot", d.ID), slog.String("was_iccid", prev.ICCID))
			removedID := empty
			removedID.ICCID = prev.ICCID
			removedID.IMSI = prev.IMSI
			m.emit(Event{Type: EventCardRemoved, ReaderID: d.ID, Identity: removedID})
		} else if d.CardPresent && prev.Present && cardATRChanged(prev.ATRHex, d.ATRHex) {
			// A card was hot-swapped without an observable empty-slot poll. ATR changed,
			// so reset the session and probe the new card.
			if derr := act.DropSession(ctx); derr != nil {
				m.logger.Debug("failed to drop session after card change",
					slog.String("slot", d.ID), slog.String("err", derr.Error()))
			}
			id := m.probeReader(ctx, act, "")
			m.logger.Info("SIM card changed",
				slog.String("slot", d.ID),
				slog.String("iccid", id.ICCID),
				slog.String("imsi", id.IMSI),
			)
			m.emit(Event{Type: EventCardUpdated, ReaderID: d.ID, Identity: id})
		} else if d.CardPresent && prev.Present && prev.ICCID == "" && prev.Error != "" && time.Since(prev.ProbedAt) >= 3*time.Second {
			// Transient boot-time probe failure after hotplug: drop stale session and retry safely without PIN.
			if derr := act.DropSession(ctx); derr != nil {
				m.logger.Debug("failed to drop session before retry probe",
					slog.String("slot", d.ID), slog.String("err", derr.Error()))
			}
			id := m.probeReader(ctx, act, "")
			if id.ICCID != "" || id.Error != prev.Error {
				m.logger.Info("SIM card probe retried",
					slog.String("slot", d.ID),
					slog.String("iccid", id.ICCID),
					slog.String("imsi", id.IMSI),
				)
				m.emit(Event{Type: EventCardUpdated, ReaderID: d.ID, Identity: id})
			}
		}
	}

	return m.Cards(), nil
}

func cardATRChanged(prevATR, nextATR string) bool {
	if prevATR == "" || nextATR == "" {
		return false
	}
	return !strings.EqualFold(prevATR, nextATR)
}

func (m *Manager) probeReader(ctx context.Context, act *ReaderActor, pin string) hal.SIMIdentity {
	probeCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	var probed hal.SIMIdentity
	err := act.ExecuteWithState(probeCtx, true, func(txCtx context.Context, sess hal.CardSession, st *actorSessionState) error {
		id, perr := usim.ProbeCardTx(txCtx, act.desc, sess, pin, m.minPINTries, st.pinVerified)
		probed = id
		if perr != nil {
			return perr
		}
		if id.ICCID != "" {
			st.iccid = id.ICCID
		}
		if id.USIMAID != "" {
			st.usimAID = id.USIMAID
			st.adfSelected = true
		} else {
			st.adfSelected = false
		}
		if pin != "" && id.IMSI != "" {
			st.pinVerified = true
			st.pinEnabled = true
		}
		if st.pinEnabled && id.PINEnabled != nil && !*id.PINEnabled {
			pinOn := true
			probed.PINEnabled = &pinOn
		}
		return nil
	})
	if err != nil {
		probed = hal.SIMIdentity{
			ReaderID:    act.desc.ID,
			ReaderName:  act.desc.Name,
			USBPortPath: act.desc.USBPortPath,
			Backend:     act.desc.Backend,
			Present:     !errors.Is(err, hal.ErrNoCard),
			Error:       err.Error(),
		}
	}
	probed.ProbedAt = time.Now().UTC()
	act.setIdentity(probed)
	return probed
}

// Run starts the background hotplug monitor loop (instant Linux Netlink USB uevents + fallback periodic card-slot polling) until ctx is cancelled.
func (m *Manager) Run(ctx context.Context) {
	_, _ = m.ScanOnce(ctx)

	triggerCh := make(chan struct{}, 1)
	go watchLinuxUSBHotplug(ctx, m.logger, func() {
		select {
		case triggerCh <- struct{}{}:
		default:
		}
	})

	var tickCh <-chan time.Time
	if m.pollInterval > 0 {
		ticker := time.NewTicker(m.pollInterval)
		defer ticker.Stop()
		tickCh = ticker.C
	} else {
		m.logger.Info("periodic HAL hotplug polling disabled; relying on USB uevents and manual scans")
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-triggerCh:
			if _, err := m.ScanOnce(ctx); err != nil {
				m.logger.Debug("uevent hotplug scan warning", slog.String("err", err.Error()))
			}
		case <-tickCh:
			if _, err := m.ScanOnce(ctx); err != nil {
				m.logger.Debug("hotplug scan warning", slog.String("err", err.Error()))
			}
		}
	}
}

// Close shuts down all ReaderActors and closes the underlying backend.
func (m *Manager) Close() error {
	m.mu.Lock()
	actors := make([]*ReaderActor, 0, len(m.actors))
	for id, a := range m.actors {
		actors = append(actors, a)
		delete(m.actors, id)
	}
	m.mu.Unlock()

	for _, a := range actors {
		a.Stop()
	}
	return m.backend.Close()
}

// Cards returns a sorted snapshot of all detected readers and their SIM identities.
func (m *Manager) Cards() []hal.SIMIdentity {
	m.mu.RLock()
	out := make([]hal.SIMIdentity, 0, len(m.actors))
	for _, a := range m.actors {
		out = append(out, a.Identity())
	}
	m.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		return out[i].ReaderID < out[j].ReaderID
	})
	return out
}

// ProbeWithPIN explicitly verifies a PIN on a specific readerID and refreshes its cached SIM identity (IMSI/SMSC).
func (m *Manager) ProbeWithPIN(ctx context.Context, readerID, pin string) (hal.SIMIdentity, error) {
	m.mu.RLock()
	act, ok := m.actors[readerID]
	m.mu.RUnlock()
	if !ok {
		return hal.SIMIdentity{}, fmt.Errorf("%w: %s", hal.ErrReaderNotFound, readerID)
	}
	id := m.probeReader(ctx, act, pin)
	m.emit(Event{Type: EventCardUpdated, ReaderID: readerID, Identity: id})
	if id.Error != "" && id.IMSI == "" {
		return id, fmt.Errorf("%s", id.Error)
	}
	return id, nil
}

// RefreshReader cold-resets the card session on readerID (so a newly enabled/disabled
// eUICC profile boots on basic channel 0), re-probes ICCID/IMSI, and emits EventCardUpdated.
func (m *Manager) RefreshReader(ctx context.Context, readerID string) (hal.SIMIdentity, error) {
	act, err := m.ActorByReader(readerID)
	if err != nil {
		return hal.SIMIdentity{}, err
	}
	resetCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()

	_ = act.ExecuteWithState(resetCtx, false, func(txCtx context.Context, sess hal.CardSession, st *actorSessionState) error {
		if rs, ok := sess.(hal.ResettableSession); ok {
			if rerr := rs.Reset(txCtx); rerr == nil {
				*st = actorSessionState{epoch: sessionEpoch(sess)}
				return nil
			}
		}
		return hal.ErrCardIdentityChange // forces ReaderActor.loop() to drop and reconnect on next probe
	})

	id := m.probeReader(ctx, act, "")
	m.emit(Event{Type: EventCardUpdated, ReaderID: act.desc.ID, Identity: id})
	return id, nil
}

// ResolveActor locates the exact ReaderActor holding a SIM card:
//  1. Authoritative ICCID match across all present cards (works even if user moved SIM to another USB reader!)
//  2. Physical USBPortPath match ONLY IF its card ICCID is empty or matches expectedICCID (never burns PIN on wrong card!)
func (m *Manager) ResolveActor(expectedICCID, usbPortPath string) (*ReaderActor, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if expectedICCID != "" {
		for _, a := range m.actors {
			id := a.Identity()
			if id.Present && id.ICCID == expectedICCID {
				return a, nil
			}
		}
	}
	if usbPortPath != "" {
		for _, a := range m.actors {
			id := a.Identity()
			if id.Present && a.desc.USBPortPath == usbPortPath {
				if expectedICCID != "" && id.ICCID != "" && id.ICCID != expectedICCID {
					return nil, fmt.Errorf("%w: slot %s has ICCID %s, expected %s",
						hal.ErrCardIdentityChange, a.desc.ID, id.ICCID, expectedICCID)
				}
				return a, nil
			}
		}
	}
	return nil, hal.ErrNoCard
}

// ActorByReader locates a ReaderActor by reader ID, pcsc:-prefixed ID, exact reader
// name, or case-insensitive substring. An empty reference picks the first reader
// with a present card (or the first known reader otherwise).
func (m *Manager) ActorByReader(readerRef string) (*ReaderActor, error) {
	m.mu.RLock()
	actors := make([]*ReaderActor, 0, len(m.actors))
	for _, a := range m.actors {
		actors = append(actors, a)
	}
	m.mu.RUnlock()

	if len(actors) == 0 {
		return nil, hal.ErrReaderNotFound
	}
	sort.Slice(actors, func(i, j int) bool {
		return actors[i].desc.ID < actors[j].desc.ID
	})

	ref := strings.TrimSpace(readerRef)
	if ref == "" {
		for _, a := range actors {
			if a.Identity().Present {
				return a, nil
			}
		}
		return actors[0], nil
	}

	for _, a := range actors {
		id := a.Identity()
		if id.ReaderID == ref || id.ReaderID == "pcsc:"+ref {
			return a, nil
		}
	}
	for _, a := range actors {
		if strings.EqualFold(a.Identity().ReaderName, ref) {
			return a, nil
		}
	}
	lowerRef := strings.ToLower(ref)
	for _, a := range actors {
		id := a.Identity()
		if strings.Contains(strings.ToLower(id.ReaderName), lowerRef) ||
			strings.Contains(strings.ToLower(id.ReaderID), lowerRef) {
			return a, nil
		}
	}
	return nil, fmt.Errorf("%w: %s", hal.ErrReaderNotFound, ref)
}

// BoundAuthenticator implements hal.Authenticator backed by a physical SIM via ReaderActor's atomic queue.
type BoundAuthenticator struct {
	mgr      *Manager
	imsi     string
	iccid    string
	usbPort  string
	pin      string
	minTries int
}

func (m *Manager) NewAuthenticator(imsi, iccid, usbPort, pin string) *BoundAuthenticator {
	return &BoundAuthenticator{
		mgr:      m,
		imsi:     imsi,
		iccid:    iccid,
		usbPort:  usbPort,
		pin:      pin,
		minTries: m.minPINTries,
	}
}

func (b *BoundAuthenticator) IMSI() string { return b.imsi }

// AuthenticateAKA performs an atomic [Verify ICCID (once/epoch) -> Select ADF.USIM (once/epoch) -> Verify CHV1 (once/epoch) -> AUTHENTICATE] transaction!
func (b *BoundAuthenticator) AuthenticateAKA(ctx context.Context, rand16, autn16 []byte) (*hal.AKAResult, error) {
	act, err := b.mgr.ResolveActor(b.iccid, b.usbPort)
	if err != nil {
		return nil, err
	}

	var res *hal.AKAResult
	txErr := act.ExecuteWithState(ctx, true, func(txCtx context.Context, sess hal.CardSession, st *actorSessionState) error {
		// Double-check ICCID once per power epoch before sending any PIN or AKA challenge to guarantee zero cross-SIM contamination!
		if b.iccid != "" {
			if st.iccid == "" {
				st.adfSelected = false
				gotICCID, ierr := usim.ReadICCID(txCtx, sess)
				if ierr != nil {
					return ierr
				}
				st.iccid = gotICCID
			}
			if st.iccid != "" && st.iccid != b.iccid {
				return fmt.Errorf("%w: read %s, expected %s", hal.ErrCardIdentityChange, st.iccid, b.iccid)
			}
		}

		ensureUSIMAndPIN := func() error {
			if !st.adfSelected {
				aid, serr := usim.SelectADFUSIM(txCtx, sess)
				if serr != nil {
					return serr
				}
				st.usimAID = aid
				st.adfSelected = true
			}
			if b.pin != "" && !st.pinVerified {
				if _, perr := usim.VerifyPIN(txCtx, sess, b.pin, b.minTries); perr != nil {
					return perr
				}
				st.pinVerified = true
				st.pinEnabled = true
			}
			return nil
		}

		if err := ensureUSIMAndPIN(); err != nil {
			return err
		}

		var aerr error
		res, aerr = usim.Authenticate3GPPAKA(txCtx, sess, rand16, autn16)
		if aerr != nil {
			var swErr *hal.SWError
			needReselect := (errors.Is(aerr, hal.ErrPINRequired) && b.pin != "") ||
				(errors.As(aerr, &swErr) &&
					((swErr.SW1 == 0x69 && swErr.SW2 == 0x85) ||
						(swErr.SW1 == 0x6A && swErr.SW2 == 0x88) ||
						(swErr.SW1 == 0x6D && swErr.SW2 == 0x00) ||
						(swErr.SW1 == 0x6E && swErr.SW2 == 0x00)))
			if needReselect {
				st.adfSelected = false
				st.pinVerified = false
				if rerr := ensureUSIMAndPIN(); rerr != nil {
					return rerr
				}
				res, aerr = usim.Authenticate3GPPAKA(txCtx, sess, rand16, autn16)
			}
		}
		return aerr
	})
	return res, txErr
}
