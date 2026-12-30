package sipserver

import (
	"context"
	"crypto/tls"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/netstack"
	"github.com/zzzz0317/vowifigw/internal/ims/media"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
	"github.com/zzzz0317/vowifigw/internal/store"
)

// LineBridge provides access to a running SIM line's IMS SIP UA, VirtualNIC, and SMS sender.
type LineBridge struct {
	Line      config.LineConfig
	IMS       *ua.Client
	VNIC      *netstack.VirtualNIC
	SendMOSMS func(ctx context.Context, to, text string) error
}

type registeredContact struct {
	Username  string
	LineID    string
	Peer      localSIPPeer
	UpdatedAt time.Time
}

// ActiveCallSnapshot describes an in-progress VoWiFi call for real-time WebUI display.
type ActiveCallSnapshot struct {
	CallID     string     `json:"call_id"`
	DBRecordID int64      `json:"db_record_id,omitempty"`
	LineID     string     `json:"line_id"`
	Direction  string     `json:"direction"` // "in" | "out"
	Peer       string     `json:"peer"`
	Via        string     `json:"via"` // "" | "browser" | "sip"
	SIPUser    string     `json:"sip_user,omitempty"`
	State      string     `json:"state"` // "dialing" | "ringing" | "connected"
	StartedAt  time.Time  `json:"started_at"`
	AnsweredAt *time.Time `json:"answered_at,omitempty"`
	ElapsedMs  int64      `json:"elapsed_ms,omitempty"`
}

type activeCall struct {
	DBRecordID int64
	LineID     string
	Direction  string // "in" | "out"
	Peer       string
	Via        string // "" | "browser" | "sip"
	SIPUser    string
	State      string // "dialing" | "ringing" | "connected"
	StartedAt  time.Time
	AnsweredAt *time.Time
	IMSCallID  string
	LANCallID  string
	LANFrom    string
	LANTo      string
	LANContact string
	LANPeer    localSIPPeer
	IMSPeerURI string
	IMSFrom    string
	IMSTo      string
	IMSRoutes  []string
	IMSSDPBody string
	RTP        *media.RTPBridge
	Answered   bool
	// Pending call legs while dialing/ringing
	PendingIMSSDP     media.SDPInfo
	PendingIMSRTP     uint16
	PendingIMSToTag   string
	PendingLANRTP     *net.UDPConn
	PendingIMSReq     *ua.Message
	PendingIMSReply   func(*ua.Message) error
	PendingLANInv     *ua.Message
	PendingLANReq     *ua.Message
	PendingOutINVITE  *ua.Message
	CancelInvite      context.CancelFunc
	GotIMSProvisional bool
	finalized         atomic.Bool
}

// Server implements a native SIP B2BUA (UDP/TCP/TLS) supporting BOTH:
//   - Unified single-port account-based routing (e.g. port 5060, different SIP username per SIM card)
//   - Legacy per-SIM dedicated port blocks (e.g. 5060, 5070...)
type Server struct {
	cfgMgr   *config.Manager
	db       *store.Store
	logger   *slog.Logger
	onCallEv func(rec store.CallRecord)

	rtpNext atomic.Uint32

	mu            sync.RWMutex
	mainUDP       *net.UDPConn
	mainTCP       net.Listener
	mainTLS       net.Listener
	tlsCfg        *tls.Config
	dedicUDPs     map[int]*net.UDPConn   // dedicated_port -> UDP listener
	lines         map[string]*LineBridge // lineID -> active IMS bridge
	contacts      map[string]*registeredContact
	callsByIMS    map[string]*activeCall
	callsByLAN    map[string]*activeCall
	streams       map[*sipStream]struct{}
	browserSinks  map[string]*BrowserAudioCall // callID -> active WebUI browser softphone audio session
	onBrowserRing func(callID, lineID, caller string)
	onActiveCalls func([]ActiveCallSnapshot)
	nonces        *nonceStore
	closed        bool
}

// BrowserAudioCall bridges 20ms 8kHz PCM16 WebSocket frames directly to/from a SIM's inner VirtualNIC AMR RTP!
type BrowserAudioCall struct {
	CallID        string
	LineID        string
	Direction     string
	Peer          string
	imsUDP        net.PacketConn
	imsTarget     *net.UDPAddr
	codec         *media.AMRCodec
	amrPT         uint8
	dtmfPT        uint8
	imsSSRCLocked bool
	imsSSRC       uint32
	localToTag    string
	seq           uint16
	ts            uint32
	onPCMDown     func(pcm16LE []byte)
	inboundReq    *ua.Message
	inboundReply  func(*ua.Message) error
	logger        *slog.Logger
	txPkts        atomic.Uint64
	rxPkts        atomic.Uint64
	codecErrs     atomic.Uint64
	txErrs        atomic.Uint64
	stopOnce      sync.Once
}

func NewServer(cfgMgr *config.Manager, db *store.Store, logger *slog.Logger, onCallEv func(store.CallRecord)) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	snap := cfgMgr.Snapshot()
	startPort := uint32(snap.SIP.RTPPortStart)
	if startPort < 1024 {
		startPort = 10000
	}
	s := &Server{
		cfgMgr:       cfgMgr,
		db:           db,
		logger:       logger,
		onCallEv:     onCallEv,
		dedicUDPs:    make(map[int]*net.UDPConn),
		lines:        make(map[string]*LineBridge),
		contacts:     make(map[string]*registeredContact),
		callsByIMS:   make(map[string]*activeCall),
		callsByLAN:   make(map[string]*activeCall),
		browserSinks: make(map[string]*BrowserAudioCall),
		streams:      make(map[*sipStream]struct{}),
		nonces:       newNonceStore(),
	}
	s.rtpNext.Store(startPort)
	return s
}

func (s *Server) SetBrowserRingCallback(cb func(callID, lineID, caller string)) {
	s.mu.Lock()
	s.onBrowserRing = cb
	s.mu.Unlock()
}

func (s *Server) SetActiveCallsCallback(cb func([]ActiveCallSnapshot)) {
	s.mu.Lock()
	s.onActiveCalls = cb
	s.mu.Unlock()
}

// ActiveCalls returns a sorted snapshot of all currently active calls.
func (s *Server) ActiveCalls() []ActiveCallSnapshot {
	now := time.Now()
	s.mu.RLock()
	out := make([]ActiveCallSnapshot, 0, len(s.callsByIMS))
	for _, ac := range s.callsByIMS {
		snap := ActiveCallSnapshot{
			CallID:     ac.IMSCallID,
			DBRecordID: ac.DBRecordID,
			LineID:     ac.LineID,
			Direction:  ac.Direction,
			Peer:       ac.Peer,
			Via:        ac.Via,
			SIPUser:    ac.SIPUser,
			State:      ac.State,
			StartedAt:  ac.StartedAt,
		}
		if ac.AnsweredAt != nil {
			t := *ac.AnsweredAt
			snap.AnsweredAt = &t
			if elapsed := now.Sub(t).Milliseconds(); elapsed > 0 {
				snap.ElapsedMs = elapsed
			}
		}
		out = append(out, snap)
	}
	s.mu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].StartedAt.Equal(out[j].StartedAt) {
			return out[i].StartedAt.Before(out[j].StartedAt)
		}
		return out[i].CallID < out[j].CallID
	})
	return out
}

func (s *Server) notifyActiveCalls() {
	s.mu.RLock()
	cb := s.onActiveCalls
	s.mu.RUnlock()
	if cb == nil {
		return
	}
	cb(s.ActiveCalls())
}

func (s *Server) recordAddCall(rec store.CallRecord) store.CallRecord {
	if s.db != nil {
		if saved, err := s.db.AddCall(context.Background(), rec); err == nil {
			rec = saved
		}
	}
	if s.onCallEv != nil {
		s.onCallEv(rec)
	}
	return rec
}

func (s *Server) recordCallRinging(id int64) {
	if s.db == nil || id <= 0 {
		return
	}
	rec, changed, err := s.db.MarkCallRinging(context.Background(), id)
	if err == nil && changed && s.onCallEv != nil {
		s.onCallEv(rec)
	}
}

func (s *Server) recordCallAnswered(id int64, via string, answeredAt time.Time) {
	if s.db == nil || id <= 0 {
		return
	}
	rec, err := s.db.MarkCallAnswered(context.Background(), id, via, answeredAt)
	if err == nil && s.onCallEv != nil {
		s.onCallEv(rec)
	}
}

func (s *Server) finalizeCallOnce(ac *activeCall, status, reason string) {
	if ac == nil || !ac.finalized.CompareAndSwap(false, true) {
		return
	}
	if s.db == nil || ac.DBRecordID <= 0 {
		return
	}
	rec, err := s.db.FinalizeCallAndGet(context.Background(), ac.DBRecordID, status, reason)
	if err == nil && s.onCallEv != nil {
		s.onCallEv(rec)
	}
}

func (s *Server) sendIMSBYE(lb *LineBridge, peerURI, fromHdr, toHdr, callID string, routes []string) {
	if lb == nil || lb.IMS == nil || peerURI == "" {
		return
	}
	bye := &ua.Message{
		Method:     "BYE",
		RequestURI: peerURI,
	}
	lb.IMS.DecorateInDialogRequest(bye, routes, true)
	bye.SetHeader("From", fromHdr)
	bye.SetHeader("To", toHdr)
	bye.SetHeader("Call-ID", callID)
	bye.SetHeader("CSeq", fmt.Sprintf("%d BYE", lb.IMS.NextCSeq()))
	if err := lb.IMS.WriteProtected(bye); err != nil {
		s.logger.Warn("failed to send BYE to IMS P-CSCF",
			slog.String("call_id", callID),
			slog.String("err", err.Error()),
		)
	}
}

func buildIMSCancelFromInvite(inv *ua.Message) *ua.Message {
	if inv == nil {
		return nil
	}
	cseqNum, _ := inv.CSeq()
	cancel := &ua.Message{
		Method:     "CANCEL",
		RequestURI: inv.RequestURI,
	}
	for _, v := range inv.HeaderValues("Via") {
		cancel.AddHeader("Via", v)
	}
	for _, r := range inv.HeaderValues("Route") {
		cancel.AddHeader("Route", r)
	}
	for _, name := range []string{
		"Max-Forwards",
		"From",
		"To",
		"Call-ID",
		"Security-Verify",
		"Require",
		"Proxy-Require",
		"P-Access-Network-Info",
		"User-Agent",
	} {
		if val := inv.Header(name); val != "" {
			cancel.SetHeader(name, val)
		}
	}
	cancel.SetHeader("CSeq", fmt.Sprintf("%d CANCEL", cseqNum))
	return cancel
}

func buildLANCancelFromInvite(lanInv *ua.Message) *ua.Message {
	if lanInv == nil {
		return nil
	}
	cseqNum, _ := lanInv.CSeq()
	cancel := &ua.Message{
		Method:     "CANCEL",
		RequestURI: lanInv.RequestURI,
	}
	for _, v := range lanInv.HeaderValues("Via") {
		cancel.AddHeader("Via", v)
	}
	for _, name := range []string{"Max-Forwards", "From", "To", "Call-ID"} {
		if val := lanInv.Header(name); val != "" {
			cancel.SetHeader(name, val)
		}
	}
	cancel.SetHeader("CSeq", fmt.Sprintf("%d CANCEL", cseqNum))
	return cancel
}

func sipStatusToCallDisposition(statusCode int) string {
	switch statusCode {
	case 486, 600:
		return "busy"
	case 603:
		return "rejected"
	case 487:
		return "cancelled"
	default:
		return "failed"
	}
}

// Start binds the main unified SIP UDP/TCP/TLS listeners (plus any configured
// dedicated per-line SIP UDP ports).
func (s *Server) Start() error {
	snap := cfgMgr.SnapshotSafe(s.cfgMgr)
	if snap.SIP.ListenUDP != "" && snap.SIP.RoutingMode != "none" {
		addr, err := net.ResolveUDPAddr("udp4", snap.SIP.ListenUDP)
		if err == nil {
			conn, lerr := net.ListenUDP("udp4", addr)
			if lerr != nil {
				s.logger.Warn("unified SIP UDP port busy, skipping unified listener", slog.String("addr", snap.SIP.ListenUDP), slog.String("err", lerr.Error()))
			} else {
				s.mu.Lock()
				s.mainUDP = conn
				s.mu.Unlock()
				s.logger.Info("local SIP B2BUA listening", slog.String("udp", conn.LocalAddr().String()), slog.String("mode", snap.SIP.RoutingMode))
				go s.udpReadLoop(conn, "")
			}
		}
	}

	s.mu.RLock()
	tlsCfg := s.tlsCfg
	s.mu.RUnlock()
	if snap.SIP.ListenTCP != "" && snap.SIP.RoutingMode != "none" {
		ln, err := net.Listen("tcp", snap.SIP.ListenTCP)
		if err != nil {
			s.logger.Warn("unified SIP TCP port busy, skipping listener",
				slog.String("addr", snap.SIP.ListenTCP), slog.String("err", err.Error()))
		} else {
			s.mu.Lock()
			s.mainTCP = ln
			s.mu.Unlock()
			s.logger.Info("local SIP B2BUA TCP listening", slog.String("tcp", ln.Addr().String()))
			go s.acceptStreamLoop(ln, false)
		}
	}
	if snap.SIP.ListenTLS != "" && snap.SIP.RoutingMode != "none" {
		if tlsCfg == nil {
			s.logger.Warn("SIP TLS listener disabled because server TLS is not enabled",
				slog.String("addr", snap.SIP.ListenTLS))
		} else {
			ln, err := tls.Listen("tcp", snap.SIP.ListenTLS, tlsCfg)
			if err != nil {
				s.logger.Warn("unified SIP TLS port busy, skipping listener",
					slog.String("addr", snap.SIP.ListenTLS), slog.String("err", err.Error()))
			} else {
				s.mu.Lock()
				s.mainTLS = ln
				s.mu.Unlock()
				s.logger.Info("local SIP B2BUA TLS listening", slog.String("tls", ln.Addr().String()))
				go s.acceptStreamLoop(ln, true)
			}
		}
	}

	for _, l := range snap.Lines {
		if l.DedicatedPort > 0 {
			s.ensureDedicatedListener(l.DedicatedPort, l.ID)
		}
	}
	return nil
}

func cfgMgrSnapshot(m *config.Manager) config.Config {
	return m.Snapshot()
}

var cfgMgr = struct {
	SnapshotSafe func(*config.Manager) config.Config
}{
	SnapshotSafe: cfgMgrSnapshot,
}

func (s *Server) ensureDedicatedListener(port int, pinnedLineID string) {
	s.mu.Lock()
	if _, exists := s.dedicUDPs[port]; exists {
		s.mu.Unlock()
		return
	}
	s.mu.Unlock()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: port})
	if err != nil {
		return
	}
	s.mu.Lock()
	s.dedicUDPs[port] = conn
	s.mu.Unlock()
	go s.udpReadLoop(conn, pinnedLineID)
}

func (s *Server) RegisterActiveLine(lb *LineBridge) {
	s.mu.Lock()
	s.lines[lb.Line.ID] = lb
	s.mu.Unlock()
	if lb.Line.DedicatedPort > 0 {
		s.ensureDedicatedListener(lb.Line.DedicatedPort, lb.Line.ID)
	}
}

func (s *Server) UnregisterActiveLine(lineID string) {
	var droppedCalls []*activeCall
	var droppedBCs []*BrowserAudioCall
	s.mu.Lock()
	delete(s.lines, lineID)
	for cid, ac := range s.callsByIMS {
		if ac.LineID == lineID {
			delete(s.callsByIMS, cid)
			if ac.LANCallID != "" {
				delete(s.callsByLAN, ac.LANCallID)
			}
			droppedCalls = append(droppedCalls, ac)
		}
	}
	for cid, bc := range s.browserSinks {
		if bc.LineID == lineID {
			delete(s.browserSinks, cid)
			droppedBCs = append(droppedBCs, bc)
		}
	}
	s.mu.Unlock()

	for _, bc := range droppedBCs {
		bc.Close()
	}
	for _, ac := range droppedCalls {
		if ac.CancelInvite != nil {
			ac.CancelInvite()
		}
		if ac.RTP != nil {
			ac.RTP.Close()
		}
		if ac.PendingLANRTP != nil {
			_ = ac.PendingLANRTP.Close()
		}
		s.finalizeCallOnce(ac, "ended", "line disconnected")
	}
	if len(droppedCalls) > 0 || len(droppedBCs) > 0 {
		s.notifyActiveCalls()
	}
}

func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	if s.mainUDP != nil {
		_ = s.mainUDP.Close()
	}
	if s.mainTCP != nil {
		_ = s.mainTCP.Close()
	}
	if s.mainTLS != nil {
		_ = s.mainTLS.Close()
	}
	for _, c := range s.dedicUDPs {
		_ = c.Close()
	}
	for _, ac := range s.callsByIMS {
		if ac.RTP != nil {
			ac.RTP.Close()
		}
	}
	s.mu.Unlock()
	s.closeStreams()
}

func (s *Server) writeLocalSIP(peer localSIPPeer, msg *ua.Message) {
	if peer == nil || msg == nil {
		return
	}
	s.logger.Debug("LAN SIP TX",
		slog.String("local", peer.LocalAddr().String()),
		slog.String("remote", peer.RemoteAddr().String()),
		slog.String("summary", msg.Summary()),
		slog.String("call_id", msg.CallID()),
		slog.String("cseq", msg.Header("CSeq")),
		slog.String("sip", msg.DebugString()),
	)
	if err := peer.WriteMessage(msg); err != nil {
		s.logger.Warn("LAN SIP write failed",
			slog.String("remote", peer.RemoteAddr().String()),
			slog.String("summary", msg.Summary()),
			slog.String("err", err.Error()),
		)
	}
}

func (s *Server) advertisedIP() string {
	ip := s.cfgMgr.Snapshot().Server.AdvertiseAddress
	if ip == "" {
		ip = config.DetectPrimaryLANIPv4()
	}
	return ip
}

func (s *Server) udpReadLoop(conn *net.UDPConn, pinnedLineID string) {
	buf := make([]byte, 65535)
	for {
		n, raddr, err := conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		if n < 16 {
			continue
		}
		msg, perr := ua.ParseDatagram(buf[:n])
		if perr != nil {
			s.logger.Debug("failed to parse LAN SIP UDP datagram",
				slog.String("remote", raddr.String()),
				slog.Int("bytes", n),
				slog.String("err", perr.Error()),
			)
			continue
		}
		peer := &udpPeer{conn: conn, raddr: raddr}
		s.logger.Debug("LAN SIP RX",
			slog.String("local", conn.LocalAddr().String()),
			slog.String("remote", raddr.String()),
			slog.String("pinned_line", pinnedLineID),
			slog.String("summary", msg.Summary()),
			slog.String("call_id", msg.CallID()),
			slog.String("cseq", msg.Header("CSeq")),
			slog.String("sip", msg.DebugString()),
		)
		go s.handleLocalSIPPacket(peer, pinnedLineID, msg)
	}
}

func (s *Server) handleLocalSIPPacket(peer localSIPPeer, pinnedLineID string, msg *ua.Message) {
	if msg.IsResponse {
		s.handleLocalSIPResponse(msg)
		return
	}

	switch msg.Method {
	case "ACK":
		// ACK is part of an existing dialog and never receives a response.
		return

	case "OPTIONS":
		s.writeLocalSIP(peer, ua.BuildResponseFor(msg, 200, "OK"))
		return
	}

	lineCfg, fromUser, ok := s.requireLocalAuth(peer, pinnedLineID, msg)
	if !ok {
		return
	}
	switch msg.Method {
	case "REGISTER":
		s.handleLocalRegister(peer, lineCfg, fromUser, msg)
	case "MESSAGE":
		s.handleLocalSMS(peer, lineCfg, msg)
	case "INVITE":
		s.handleLocalOutboundInvite(peer, lineCfg, fromUser, msg)
	case "BYE", "CANCEL":
		status, reason := s.teardownCallFromLAN(msg.CallID(), lineCfg.ID, fromUser)
		s.writeLocalSIP(peer, ua.BuildResponseFor(msg, status, reason))
	default:
		s.writeLocalSIP(peer, ua.BuildResponseFor(msg, 405, "Method Not Allowed"))
	}
}

func (s *Server) handleLocalRegister(peer localSIPPeer, lineCfg config.LineConfig, fromUser string, req *ua.Message) {
	s.mu.Lock()
	s.contacts[fromUser] = &registeredContact{
		Username:  fromUser,
		LineID:    lineCfg.ID,
		Peer:      peer,
		UpdatedAt: time.Now(),
	}
	s.mu.Unlock()
	s.logger.Debug("local SIP client registered",
		slog.String("username", fromUser),
		slog.String("line_id", lineCfg.ID),
		slog.String("contact_addr", peerLogAddr(peer)),
		slog.String("transport", peer.Network()),
	)

	resp := ua.BuildResponseFor(req, 200, "OK")
	resp.AddHeader("Contact", req.Header("Contact"))
	resp.AddHeader("Expires", "300")
	s.writeLocalSIP(peer, resp)
}

func (s *Server) handleLocalSMS(peer localSIPPeer, lineCfg config.LineConfig, req *ua.Message) {
	s.mu.RLock()
	lb := s.lines[lineCfg.ID]
	s.mu.RUnlock()
	if lb == nil || lb.SendMOSMS == nil {
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 503, "VoWiFi Line Not Registered"))
		return
	}

	destNum := extractSIPUsername(req.RequestURI)
	if destNum == "" {
		destNum = extractSIPUsername(req.Header("To"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := lb.SendMOSMS(ctx, destNum, string(req.Body)); err != nil {
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 502, "Carrier SMS Failed"))
		return
	}
	s.writeLocalSIP(peer, ua.BuildResponseFor(req, 202, "Accepted"))
}

func (s *Server) handleLocalOutboundInvite(peer localSIPPeer, lineCfg config.LineConfig, fromUser string, req *ua.Message) {
	s.writeLocalSIP(peer, ua.BuildResponseFor(req, 100, "Trying"))

	s.mu.RLock()
	lb := s.lines[lineCfg.ID]
	s.mu.RUnlock()
	if lb == nil || lb.IMS == nil || lb.VNIC == nil {
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 503, "VoWiFi Line Offline"))
		return
	}

	lanSDP, err := media.ParseSDP(string(req.Body))
	if err != nil {
		s.logger.Warn("failed to parse LAN outbound INVITE SDP",
			slog.String("line_id", lineCfg.ID),
			slog.String("call_id", req.CallID()),
			slog.String("err", err.Error()),
			slog.String("raw_sdp", string(req.Body)),
		)
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 488, "Not Acceptable Here"))
		return
	}
	// Substitute peer IP if client sent private/0.0.0.0 in SDP
	if ip, ok := netip.AddrFromSlice(peerRemoteIP(peer)); ok && (!lanSDP.Addr.IsValid() || lanSDP.Addr.IsUnspecified()) {
		lanSDP.Addr = ip.Unmap()
	}

	dialNum := extractSIPUsername(req.RequestURI)
	lanRTPConn, hostRTPPort, err := s.allocHostRTPSocket()
	if err != nil {
		s.logger.Warn("failed to allocate host RTP socket for outbound call",
			slog.String("line_id", lineCfg.ID),
			slog.String("err", err.Error()),
		)
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 500, "RTP Port Exhausted"))
		return
	}
	imsRTPPort := uint16(30000 + (hostRTPPort % 10000))
	s.logger.Info("initiating outbound VoWiFi call from LAN SIP client",
		slog.String("line_id", lineCfg.ID),
		slog.String("from_user", fromUser),
		slog.String("dial_num", dialNum),
		slog.String("lan_call_id", req.CallID()),
	)
	s.logger.Debug("outbound call SDP and ports",
		slog.String("lan_sdp_addr", lanSDP.Addr.String()),
		slog.Int("lan_sdp_port", int(lanSDP.Port)),
		slog.Int("host_rtp_port", int(hostRTPPort)),
		slog.Int("ims_rtp_port", int(imsRTPPort)),
	)

	startedAt := time.Now().UTC()
	callRec := s.recordAddCall(store.CallRecord{
		LineID:    lineCfg.ID,
		IMSI:      lineCfg.IMSI,
		Direction: "out",
		Peer:      dialNum,
		SIPCallID: req.CallID(),
		Via:       "sip",
		Status:    "dialing",
		StartedAt: startedAt,
	})

	realm := lineCfg.IMSRealm()
	imsCallID := "call-" + ua.RandomHex(10) + "@" + realm
	targetURI := imsTargetURI(dialNum, realm)
	imsOffer := media.BuildIMSSDP(lb.IMS.LocalIP(), imsRTPPort, 96, false)

	inv := &ua.Message{
		Method:     "INVITE",
		RequestURI: targetURI,
		Body:       []byte(imsOffer),
	}
	lb.IMS.DecorateProtectedRequest(inv, `;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio`)
	inv.SetHeader("Contact", lb.IMS.VoiceContactHeader())
	fromHeader := fmt.Sprintf("%s;tag=%s", lb.IMS.AssociatedURI(), ua.RandomHex(6))
	toHeader := fmt.Sprintf("<%s>", targetURI)
	inv.SetHeader("From", fromHeader)
	inv.SetHeader("To", toHeader)
	inv.SetHeader("Call-ID", imsCallID)
	inv.SetHeader("CSeq", fmt.Sprintf("%d INVITE", lb.IMS.NextCSeq()))
	inv.SetHeader("Accept-Contact", `*;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel"`)
	inv.SetHeader("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, MESSAGE, NOTIFY")
	inv.SetHeader("Supported", "100rel, precondition")
	inv.SetHeader("P-Early-Media", "supported")
	inv.SetHeader("Content-Type", "application/sdp")

	ctx, cancel := context.WithTimeout(context.Background(), s.cfgMgr.Snapshot().SIP.RingTimeout)
	defer cancel()

	ac := &activeCall{
		DBRecordID:       callRec.ID,
		LineID:           lineCfg.ID,
		Direction:        "out",
		Peer:             dialNum,
		Via:              "sip",
		SIPUser:          fromUser,
		State:            "dialing",
		StartedAt:        startedAt,
		IMSCallID:        imsCallID,
		LANCallID:        req.CallID(),
		LANFrom:          req.Header("From"),
		LANTo:            req.Header("To"),
		LANContact:       extractContactOrDefault(req, ""),
		LANPeer:          peer,
		PendingLANRTP:    lanRTPConn,
		PendingLANReq:    req,
		PendingOutINVITE: inv,
		CancelInvite:     cancel,
	}
	s.mu.Lock()
	s.callsByIMS[imsCallID] = ac
	s.callsByLAN[req.CallID()] = ac
	s.mu.Unlock()
	s.notifyActiveCalls()

	var earlyAnswerSDP []byte
	captureSDP := captureIMSProvisionalSDP(&earlyAnswerSDP)
	imsResp, txErr := lb.IMS.SendInviteAndWait(ctx, inv, s.cfgMgr.Snapshot().SIP.RingTimeout, func(prov *ua.Message) {
		captureSDP(prov)
		becameRinging := false
		s.mu.Lock()
		ac.GotIMSProvisional = true
		if prov != nil && prov.StatusCode >= 180 && prov.StatusCode < 200 && ac.State == "dialing" {
			ac.State = "ringing"
			becameRinging = true
		}
		s.mu.Unlock()
		if becameRinging {
			s.writeLocalSIP(peer, ua.BuildResponseFor(req, 180, "Ringing"))
			s.recordCallRinging(callRec.ID)
			s.notifyActiveCalls()
		}
	})
	if txErr != nil || imsResp.StatusCode != 200 {
		s.mu.Lock()
		if s.callsByIMS[imsCallID] == ac {
			delete(s.callsByIMS, imsCallID)
		}
		if s.callsByLAN[req.CallID()] == ac {
			delete(s.callsByLAN, req.CallID())
		}
		s.mu.Unlock()
		_ = lanRTPConn.Close()
		s.notifyActiveCalls()
		if ac.finalized.Load() {
			return
		}
		status := "failed"
		reason := "call unanswered or rejected"
		if txErr != nil {
			reason = txErr.Error()
			s.logger.Warn("outbound IMS INVITE failed",
				slog.String("line_id", lineCfg.ID),
				slog.String("ims_call_id", imsCallID),
				slog.String("err", txErr.Error()),
			)
		} else if imsResp != nil {
			reason = fmt.Sprintf("SIP %d %s", imsResp.StatusCode, imsResp.Reason)
			s.logger.Info("outbound IMS INVITE received non-200 response",
				slog.String("line_id", lineCfg.ID),
				slog.String("ims_call_id", imsCallID),
				slog.Int("status", imsResp.StatusCode),
				slog.String("reason", imsResp.Reason),
			)
			status = sipStatusToCallDisposition(imsResp.StatusCode)
		}
		s.finalizeCallOnce(ac, status, reason)
		// Always return non-retryable 603 Decline to LAN SIP client (prevents MicroSIP infinite auto-redial on 480!)
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 603, "Decline"))
		return
	}

	// Send SIP ACK to IMS using reversed dialog Record-Route set (RFC 3261 §12.1.2)!
	dialogRoutes := ua.ExtractDialogRouteSet(imsResp, true)
	peerContact := extractContactOrDefault(imsResp, targetURI)
	ack := &ua.Message{
		Method:     "ACK",
		RequestURI: peerContact,
	}
	lb.IMS.DecorateInDialogRequest(ack, dialogRoutes, true)
	ack.SetHeader("From", fromHeader)
	ack.SetHeader("To", imsResp.Header("To"))
	ack.SetHeader("Call-ID", imsCallID)
	cseqNum, _ := inv.CSeq()
	ack.SetHeader("CSeq", fmt.Sprintf("%d ACK", cseqNum))
	if err := lb.IMS.WriteProtected(ack); err != nil {
		s.logger.Warn("failed to send outbound ACK to IMS P-CSCF",
			slog.String("line_id", lineCfg.ID),
			slog.String("ims_call_id", imsCallID),
			slog.String("err", err.Error()),
		)
	}

	answerSDP := imsAnswerSDP(imsResp, earlyAnswerSDP)
	imsSDP, serr := media.ParseSDP(string(answerSDP))
	if serr != nil {
		s.logger.Warn("failed to parse carrier SDP in outbound 200 OK",
			slog.String("line_id", lineCfg.ID),
			slog.String("ims_call_id", imsCallID),
			slog.String("err", serr.Error()),
			slog.String("raw_sdp", string(answerSDP)),
		)
		s.mu.Lock()
		if s.callsByIMS[imsCallID] == ac {
			delete(s.callsByIMS, imsCallID)
		}
		if s.callsByLAN[req.CallID()] == ac {
			delete(s.callsByLAN, req.CallID())
		}
		s.mu.Unlock()
		_ = lanRTPConn.Close()
		s.sendIMSBYE(lb, peerContact, fromHeader, imsResp.Header("To"), imsCallID, dialogRoutes)
		s.finalizeCallOnce(ac, "failed", "invalid carrier SDP")
		s.notifyActiveCalls()
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 502, "Invalid Carrier SDP"))
		return
	}

	lanPeerAddr, _ := netip.AddrFromSlice(peerRemoteIP(peer))
	bridge, berr := media.StartRTPBridge(lb.VNIC, imsRTPPort, imsSDP, lanRTPConn, lanSDP, lanPeerAddr, s.logger)
	if berr != nil {
		s.logger.Warn("failed to start RTP bridge for outbound call",
			slog.String("line_id", lineCfg.ID),
			slog.String("ims_call_id", imsCallID),
			slog.String("err", berr.Error()),
		)
		s.mu.Lock()
		if s.callsByIMS[imsCallID] == ac {
			delete(s.callsByIMS, imsCallID)
		}
		if s.callsByLAN[req.CallID()] == ac {
			delete(s.callsByLAN, req.CallID())
		}
		s.mu.Unlock()
		_ = lanRTPConn.Close()
		s.sendIMSBYE(lb, peerContact, fromHeader, imsResp.Header("To"), imsCallID, dialogRoutes)
		s.finalizeCallOnce(ac, "failed", "media bridge failed")
		s.notifyActiveCalls()
		s.writeLocalSIP(peer, ua.BuildResponseFor(req, 500, "Media Bridge Failed"))
		return
	}

	answeredAt := time.Now().UTC()
	advIP := s.cfgMgr.Snapshot().Server.AdvertiseAddress
	if advIP == "" {
		advIP = config.DetectPrimaryLANIPv4()
	}
	okResp := ua.BuildResponseFor(req, 200, "OK")
	okResp.AddHeader("Contact", fmt.Sprintf("<%s>", peerLocalURI(peer, advIP, "vowifi")))
	okResp.AddHeader("Content-Type", "application/sdp")
	okResp.Body = []byte(media.BuildLocalSIPSDP(advIP, hostRTPPort))

	s.mu.Lock()
	if s.callsByIMS[imsCallID] != ac {
		s.mu.Unlock()
		bridge.Close()
		s.sendIMSBYE(lb, peerContact, fromHeader, imsResp.Header("To"), imsCallID, dialogRoutes)
		return
	}
	ac.Answered = true
	ac.State = "connected"
	ac.AnsweredAt = &answeredAt
	ac.PendingLANRTP = nil
	ac.PendingLANReq = nil
	ac.PendingOutINVITE = nil
	ac.CancelInvite = nil
	ac.RTP = bridge
	// The 200 OK carries the gateway's local To tag for this dialog. Store
	// it so a later BYE from the IMS side uses the correct direction/tag.
	ac.LANTo = okResp.Header("To")
	ac.IMSPeerURI = peerContact
	ac.IMSFrom = fromHeader
	ac.IMSTo = imsResp.Header("To")
	ac.IMSRoutes = dialogRoutes
	ac.IMSSDPBody = imsOffer
	s.mu.Unlock()

	s.recordCallAnswered(callRec.ID, "sip", answeredAt)
	s.notifyActiveCalls()
	s.logger.Info("outbound VoWiFi call answered",
		slog.String("line_id", lineCfg.ID),
		slog.String("ims_call_id", imsCallID),
		slog.String("lan_call_id", req.CallID()),
		slog.String("ims_sdp_addr", imsSDP.Addr.String()),
		slog.Int("ims_sdp_port", int(imsSDP.Port)),
	)
	s.writeLocalSIP(peer, okResp)
}

func applySessionTimerHeaders(req, resp *ua.Message) {
	se := strings.TrimSpace(req.Header("Session-Expires"))
	if se == "" {
		se = strings.TrimSpace(req.Header("x"))
	}
	if se == "" {
		return
	}
	if !strings.Contains(strings.ToLower(se), "refresher=") {
		se += ";refresher=uac"
	}
	resp.SetHeader("Session-Expires", se)
	resp.SetHeader("Supported", "timer")
}

// HandleInboundIMSCall Request processes incoming carrier IMS `INVITE`, `BYE`, `CANCEL`, `PRACK`, or `UPDATE`!
func (s *Server) HandleInboundIMSRequest(line config.LineConfig, lb *LineBridge, req *ua.Message, replyFn func(*ua.Message) error) {
	switch req.Method {
	case "ACK":
		s.logger.Info("inbound IMS ACK received (call dialog confirmed)",
			slog.String("line_id", line.ID),
			slog.String("call_id", req.CallID()),
			slog.String("cseq", req.Header("CSeq")),
		)
		// RFC 3261: Never send a SIP response to an ACK request!

	case "PRACK", "UPDATE":
		s.logger.Info("inbound IMS in-dialog request",
			slog.String("line_id", line.ID),
			slog.String("method", req.Method),
			slog.String("call_id", req.CallID()),
			slog.String("cseq", req.Header("CSeq")),
			slog.Int("body_bytes", len(req.Body)),
		)
		resp := ua.BuildResponseFor(req, 200, "OK")
		if lb != nil && lb.IMS != nil {
			resp.SetHeader("Contact", lb.IMS.VoiceContactHeader())
		}
		applySessionTimerHeaders(req, resp)
		if err := replyFn(resp); err != nil {
			s.logger.Warn("failed to reply 200 OK to inbound IMS request",
				slog.String("line_id", line.ID),
				slog.String("method", req.Method),
				slog.String("call_id", req.CallID()),
				slog.String("err", err.Error()),
			)
		}

	case "BYE", "CANCEL":
		s.logger.Info("inbound IMS call termination request",
			slog.String("line_id", line.ID),
			slog.String("method", req.Method),
			slog.String("call_id", req.CallID()),
			slog.String("reason_hdr", req.Header("Reason")),
		)
		if err := replyFn(ua.BuildResponseFor(req, 200, "OK")); err != nil {
			s.logger.Warn("failed to reply 200 OK to inbound IMS termination request",
				slog.String("line_id", line.ID),
				slog.String("method", req.Method),
				slog.String("call_id", req.CallID()),
				slog.String("err", err.Error()),
			)
		}
		s.teardownCallFromIMS(req.CallID())

	case "INVITE":
		// Handle in-dialog session-timer refresh re-INVITE cleanly without re-ringing!
		s.mu.RLock()
		existing := s.callsByIMS[req.CallID()]
		s.mu.RUnlock()
		if existing != nil && existing.Answered {
			s.logger.Info("answering in-dialog IMS re-INVITE refresh",
				slog.String("line_id", line.ID),
				slog.String("call_id", req.CallID()),
				slog.String("cseq", req.Header("CSeq")),
			)
			re200 := ua.BuildResponseFor(req, 200, "OK")
			if lb != nil && lb.IMS != nil {
				re200.SetHeader("Contact", lb.IMS.VoiceContactHeader())
			}
			re200.SetHeader("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, MESSAGE, NOTIFY")
			applySessionTimerHeaders(req, re200)
			if existing.IMSSDPBody != "" {
				re200.AddHeader("Content-Type", "application/sdp")
				re200.Body = []byte(existing.IMSSDPBody)
			}
			if err := replyFn(re200); err != nil {
				s.logger.Warn("failed to reply 200 OK to in-dialog IMS re-INVITE",
					slog.String("line_id", line.ID),
					slog.String("call_id", req.CallID()),
					slog.String("err", err.Error()),
				)
			}
			return
		}

		if err := replyFn(ua.BuildResponseFor(req, 100, "Trying")); err != nil {
			s.logger.Warn("failed to send 100 Trying for inbound IMS INVITE",
				slog.String("line_id", line.ID),
				slog.String("call_id", req.CallID()),
				slog.String("err", err.Error()),
			)
		}
		caller := extractSIPUsername(req.Header("P-Asserted-Identity"))
		if caller == "" {
			caller = extractSIPUsername(req.Header("From"))
		}

		startedAt := time.Now().UTC()
		callRec := s.recordAddCall(store.CallRecord{
			LineID:    line.ID,
			IMSI:      line.IMSI,
			Direction: "in",
			Peer:      caller,
			SIPCallID: req.CallID(),
			Via:       "",
			Status:    "ringing",
			StartedAt: startedAt,
		})
		toTag := ua.RandomHex(6)
		ring180 := ua.BuildResponseForWithTag(req, 180, "Ringing", toTag)
		if lb != nil && lb.IMS != nil {
			ring180.SetHeader("Contact", lb.IMS.VoiceContactHeader())
		}
		ring180.SetHeader("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, MESSAGE, NOTIFY")
		if err := replyFn(ring180); err != nil {
			s.logger.Warn("failed to send 180 Ringing for inbound IMS INVITE",
				slog.String("line_id", line.ID),
				slog.String("call_id", req.CallID()),
				slog.String("err", err.Error()),
			)
		}

		// Track inbound ringing call even if no external LAN SIP contact is registered.
		ac := &activeCall{
			DBRecordID:      callRec.ID,
			LineID:          line.ID,
			Direction:       "in",
			Peer:            caller,
			Via:             "",
			State:           "ringing",
			StartedAt:       startedAt,
			IMSCallID:       req.CallID(),
			PendingIMSToTag: toTag,
			PendingIMSReq:   req,
			PendingIMSReply: replyFn,
		}
		s.mu.Lock()
		s.callsByIMS[req.CallID()] = ac
		ringCB := s.onBrowserRing
		if ringCB != nil {
			s.browserSinks[req.CallID()] = &BrowserAudioCall{
				CallID:       req.CallID(),
				LineID:       line.ID,
				Direction:    "in",
				Peer:         caller,
				localToTag:   toTag,
				inboundReq:   req,
				inboundReply: replyFn,
				logger:       s.logger,
			}
		}
		var targetContact *registeredContact
		totalContacts := len(s.contacts)
		expiredMatches := 0
		for _, c := range s.contacts {
			if c.LineID == line.ID {
				if time.Since(c.UpdatedAt) < 15*time.Minute {
					targetContact = c
					break
				}
				expiredMatches++
			}
		}
		s.mu.Unlock()

		s.logger.Info("inbound IMS VoWiFi call INVITE",
			slog.String("line_id", line.ID),
			slog.String("call_id", req.CallID()),
			slog.String("caller", caller),
			slog.String("from", req.Header("From")),
			slog.String("to", req.Header("To")),
			slog.String("require", req.Header("Require")),
			slog.String("supported", req.Header("Supported")),
			slog.Int("record_routes", len(req.HeaderValues("Record-Route"))),
			slog.Int("body_bytes", len(req.Body)),
			slog.Bool("browser_ring", ringCB != nil),
			slog.Bool("lan_contact_found", targetContact != nil),
		)
		if targetContact == nil {
			s.logger.Debug("no active LAN SIP contact matched inbound IMS INVITE",
				slog.String("line_id", line.ID),
				slog.Int("total_contacts", totalContacts),
				slog.Int("expired_line_matches", expiredMatches),
			)
		}

		if targetContact != nil {
			s.ringExternalSIPClient(line, lb, ac, req, replyFn, targetContact, caller, toTag)
		}
		s.notifyActiveCalls()
		if ringCB != nil {
			ringCB(req.CallID(), line.ID, caller)
		}

	default:
		s.logger.Warn("unhandled inbound IMS SIP request method in sipserver",
			slog.String("line_id", line.ID),
			slog.String("method", req.Method),
			slog.String("call_id", req.CallID()),
			slog.String("cseq", req.Header("CSeq")),
		)
	}
}

func (s *Server) ringExternalSIPClient(line config.LineConfig, lb *LineBridge, ac *activeCall, imsReq *ua.Message, imsReply func(*ua.Message) error, ct *registeredContact, caller string, toTag string) {
	imsSDP, err := media.ParseSDP(string(imsReq.Body))
	if err != nil {
		s.logger.Warn("failed to parse carrier SDP in inbound IMS INVITE",
			slog.String("line_id", line.ID),
			slog.String("ims_call_id", imsReq.CallID()),
			slog.String("err", err.Error()),
			slog.String("raw_sdp", string(imsReq.Body)),
		)
		return
	}
	lanRTPConn, hostRTPPort, err := s.allocHostRTPSocket()
	if err != nil {
		s.logger.Warn("failed to allocate host RTP socket for inbound call",
			slog.String("line_id", line.ID),
			slog.String("ims_call_id", imsReq.CallID()),
			slog.String("err", err.Error()),
		)
		return
	}
	advIP := s.cfgMgr.Snapshot().Server.AdvertiseAddress
	if advIP == "" {
		advIP = config.DetectPrimaryLANIPv4()
	}
	lanCID := "in-" + ua.RandomHex(8) + "@" + advIP
	contactURI := peerTargetURI(ct.Peer, ct.Username)
	localContactURI := peerLocalURI(ct.Peer, advIP, "vowifi")
	if contactURI == "" || localContactURI == "" {
		_ = lanRTPConn.Close()
		s.logger.Warn("cannot build LAN SIP contact URI",
			slog.String("line_id", line.ID),
			slog.String("lan_user", ct.Username),
		)
		return
	}

	lanInv := &ua.Message{
		Method:     "INVITE",
		RequestURI: contactURI,
		Body:       []byte(media.BuildLocalSIPSDP(advIP, hostRTPPort)),
	}
	lanInv.AddHeader("Via", peerViaHeader(ct.Peer, advIP, ua.NewBranch()))
	lanInv.AddHeader("Max-Forwards", "70")
	lanInv.AddHeader("From", fmt.Sprintf("<sip:%s@%s>;tag=%s", caller, line.IMSRealm(), ua.RandomHex(5)))
	lanInv.AddHeader("To", fmt.Sprintf("<sip:%s@%s>", ct.Username, advIP))
	lanInv.AddHeader("Call-ID", lanCID)
	lanInv.AddHeader("CSeq", "1 INVITE")
	lanInv.AddHeader("Contact", fmt.Sprintf("<%s>", localContactURI))
	lanInv.AddHeader("Content-Type", "application/sdp")

	imsRTPPort := uint16(30000 + (hostRTPPort % 10000))

	s.mu.Lock()
	if s.callsByIMS[imsReq.CallID()] != ac || ac.Answered {
		s.mu.Unlock()
		_ = lanRTPConn.Close()
		return
	}
	ac.SIPUser = ct.Username
	ac.LANCallID = lanCID
	ac.LANFrom = lanInv.Header("From")
	ac.LANTo = lanInv.Header("To")
	ac.LANPeer = ct.Peer
	ac.PendingLANInv = lanInv
	ac.PendingIMSSDP = imsSDP
	ac.PendingIMSRTP = imsRTPPort
	ac.PendingIMSToTag = toTag
	ac.PendingLANRTP = lanRTPConn
	ac.PendingIMSReq = imsReq
	ac.PendingIMSReply = imsReply
	s.callsByLAN[lanCID] = ac
	s.mu.Unlock()

	s.logger.Info("ringing external LAN SIP client",
		slog.String("line_id", line.ID),
		slog.String("ims_call_id", imsReq.CallID()),
		slog.String("lan_call_id", lanCID),
		slog.String("lan_user", ct.Username),
		slog.String("lan_addr", peerLogAddr(ct.Peer)),
		slog.String("lan_transport", ct.Peer.Network()),
		slog.Int("host_rtp_port", int(hostRTPPort)),
		slog.Int("ims_rtp_port", int(imsRTPPort)),
		slog.String("ims_sdp_addr", imsSDP.Addr.String()),
		slog.Int("ims_sdp_port", int(imsSDP.Port)),
		slog.Int("amr_pt", int(imsSDP.AMRPayload)),
		slog.Bool("octet_aligned", imsSDP.OctetAligned),
	)
	s.writeLocalSIP(ct.Peer, lanInv)
}

func (s *Server) handleLocalSIPResponse(resp *ua.Message) {
	_, method := resp.CSeq()
	if method != "INVITE" {
		return
	}
	s.mu.RLock()
	ac := s.callsByLAN[resp.CallID()]
	var lb *LineBridge
	if ac != nil {
		lb = s.lines[ac.LineID]
	}
	s.mu.RUnlock()
	if ac == nil {
		s.logger.Debug("ignoring LAN INVITE response for unknown call",
			slog.String("lan_call_id", resp.CallID()),
			slog.Int("status", resp.StatusCode),
			slog.String("reason", resp.Reason),
		)
		return
	}
	if ac.Answered || ac.PendingIMSReq == nil {
		s.logger.Debug("ignoring LAN INVITE response for already-answered or non-pending call",
			slog.String("lan_call_id", resp.CallID()),
			slog.String("ims_call_id", ac.IMSCallID),
			slog.Bool("answered", ac.Answered),
			slog.Bool("has_pending_req", ac.PendingIMSReq != nil),
			slog.Int("status", resp.StatusCode),
		)
		return
	}

	if resp.StatusCode >= 100 && resp.StatusCode < 200 {
		s.logger.Debug("LAN SIP client provisional response for incoming call",
			slog.String("lan_call_id", ac.LANCallID),
			slog.String("ims_call_id", ac.IMSCallID),
			slog.Int("status", resp.StatusCode),
			slog.String("reason", resp.Reason),
		)
		return
	}

	if resp.StatusCode >= 300 {
		s.logger.Info("LAN SIP client declined incoming call",
			slog.String("lan_call_id", ac.LANCallID),
			slog.String("ims_call_id", ac.IMSCallID),
			slog.Int("status", resp.StatusCode),
			slog.String("reason", resp.Reason),
		)
		s.mu.Lock()
		delete(s.callsByLAN, ac.LANCallID)
		delete(s.callsByIMS, ac.IMSCallID)
		bc := s.browserSinks[ac.IMSCallID]
		delete(s.browserSinks, ac.IMSCallID)
		s.mu.Unlock()
		if bc != nil {
			bc.Close()
		}
		// External LAN SIP client declined/busy
		if ac.PendingLANRTP != nil {
			_ = ac.PendingLANRTP.Close()
		}
		if ac.PendingIMSReply != nil {
			if err := ac.PendingIMSReply(ua.BuildResponseForWithTag(ac.PendingIMSReq, 486, "Busy Here", ac.PendingIMSToTag)); err != nil {
				s.logger.Warn("failed to send 486 Busy Here to IMS P-CSCF",
					slog.String("ims_call_id", ac.IMSCallID),
					slog.String("err", err.Error()),
				)
			}
		}
		s.finalizeCallOnce(ac, "rejected", "declined by local SIP client")
		s.notifyActiveCalls()
		return
	}

	if resp.StatusCode != 200 {
		return
	}
	if lb == nil || lb.IMS == nil || lb.VNIC == nil {
		s.logger.Warn("cannot answer incoming call: line bridge offline",
			slog.String("line_id", ac.LineID),
			slog.String("ims_call_id", ac.IMSCallID),
		)
		return
	}

	// Send SIP ACK to LAN SIP client
	lanContact := extractContactOrDefault(resp, peerTargetURI(ac.LANPeer, ""))
	ack := &ua.Message{
		Method:     "ACK",
		RequestURI: lanContact,
	}
	ack.AddHeader("Via", peerViaHeader(ac.LANPeer, s.advertisedIP(), ua.NewBranch()))
	ack.AddHeader("From", ac.LANFrom)
	ack.AddHeader("To", resp.Header("To"))
	ack.AddHeader("Call-ID", ac.LANCallID)
	ack.AddHeader("CSeq", "1 ACK")
	s.writeLocalSIP(ac.LANPeer, ack)

	lanSDP, err := media.ParseSDP(string(resp.Body))
	if err != nil {
		s.logger.Warn("failed to parse LAN SIP client 200 OK SDP",
			slog.String("line_id", ac.LineID),
			slog.String("ims_call_id", ac.IMSCallID),
			slog.String("err", err.Error()),
			slog.String("raw_sdp", string(resp.Body)),
		)
		return
	}
	if ip, ok := netip.AddrFromSlice(peerRemoteIP(ac.LANPeer)); ok && (!lanSDP.Addr.IsValid() || lanSDP.Addr.IsUnspecified()) {
		lanSDP.Addr = ip.Unmap()
	}

	lanPeerAddr, _ := netip.AddrFromSlice(peerRemoteIP(ac.LANPeer))
	bridge, err := media.StartRTPBridge(lb.VNIC, ac.PendingIMSRTP, ac.PendingIMSSDP, ac.PendingLANRTP, lanSDP, lanPeerAddr, s.logger)
	if err != nil {
		s.logger.Warn("failed to start RTP bridge for answered incoming call",
			slog.String("line_id", ac.LineID),
			slog.String("ims_call_id", ac.IMSCallID),
			slog.String("err", err.Error()),
		)
		return
	}

	// Answer IMS INVITE with 200 OK + RFC 3264 compliant AMR SDP answer!
	ims200 := ua.BuildResponseForWithTag(ac.PendingIMSReq, 200, "OK", ac.PendingIMSToTag)
	ims200.SetHeader("Contact", lb.IMS.VoiceContactHeader())
	ims200.SetHeader("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, MESSAGE, NOTIFY")
	applySessionTimerHeaders(ac.PendingIMSReq, ims200)
	ims200.AddHeader("Content-Type", "application/sdp")
	ims200Body := media.BuildIMSSDPAnswer(lb.IMS.LocalIP(), ac.PendingIMSRTP, ac.PendingIMSSDP)
	ims200.Body = []byte(ims200Body)
	if ac.PendingIMSReply != nil {
		if err := ac.PendingIMSReply(ims200); err != nil {
			s.logger.Warn("failed to write 200 OK answer to IMS P-CSCF",
				slog.String("ims_call_id", ac.IMSCallID),
				slog.String("err", err.Error()),
			)
		} else {
			s.logger.Info("answered incoming VoWiFi call via LAN SIP client",
				slog.String("line_id", ac.LineID),
				slog.String("ims_call_id", ac.IMSCallID),
				slog.String("lan_call_id", ac.LANCallID),
				slog.Int("ims_rtp_port", int(ac.PendingIMSRTP)),
				slog.Int("host_rtp_port", ac.PendingLANRTP.LocalAddr().(*net.UDPAddr).Port),
				slog.String("lan_sdp_addr", lanSDP.Addr.String()),
				slog.Int("lan_sdp_port", int(lanSDP.Port)),
			)
		}
	}

	answeredAt := time.Now().UTC()
	s.mu.Lock()
	bc := s.browserSinks[ac.IMSCallID]
	delete(s.browserSinks, ac.IMSCallID)
	if s.callsByIMS[ac.IMSCallID] != ac {
		s.mu.Unlock()
		if bc != nil {
			bc.Close()
		}
		bridge.Close()
		return
	}
	imsReq := ac.PendingIMSReq
	ac.Answered = true
	ac.Via = "sip"
	ac.State = "connected"
	ac.AnsweredAt = &answeredAt
	ac.RTP = bridge
	ac.LANTo = resp.Header("To")
	ac.LANContact = lanContact
	ac.IMSPeerURI = extractContactOrDefault(imsReq, "")
	ac.IMSFrom = ims200.Header("To")
	ac.IMSTo = imsReq.Header("From")
	ac.IMSRoutes = ua.ExtractDialogRouteSet(imsReq, false)
	ac.IMSSDPBody = ims200Body
	ac.PendingLANRTP = nil
	ac.PendingIMSReq = nil
	ac.PendingIMSReply = nil
	ac.PendingLANInv = nil
	s.mu.Unlock()

	if bc != nil {
		bc.Close()
	}
	s.recordCallAnswered(ac.DBRecordID, "sip", answeredAt)
	s.notifyActiveCalls()
}

func (s *Server) teardownCallFromLAN(lanCallID, lineID, fromUser string) (int, string) {
	s.mu.Lock()
	ac := s.callsByLAN[lanCallID]
	if ac == nil {
		s.mu.Unlock()
		return 481, "Call/Transaction Does Not Exist"
	}
	if ac.LineID != lineID ||
		(extractSIPUsername(ac.LANFrom) != fromUser && extractSIPUsername(ac.LANTo) != fromUser) {
		s.mu.Unlock()
		return 403, "Forbidden"
	}
	delete(s.callsByLAN, lanCallID)
	delete(s.callsByIMS, ac.IMSCallID)
	lb := s.lines[ac.LineID]
	s.mu.Unlock()

	if !ac.Answered && ac.Direction == "out" {
		s.logger.Info("cancelling unanswered outbound call from LAN side",
			slog.String("line_id", ac.LineID),
			slog.String("ims_call_id", ac.IMSCallID),
			slog.String("lan_call_id", ac.LANCallID),
		)
		if ac.CancelInvite != nil {
			ac.CancelInvite()
		}
		if ac.PendingLANRTP != nil {
			_ = ac.PendingLANRTP.Close()
		}
		if ac.GotIMSProvisional && ac.PendingOutINVITE != nil && lb != nil && lb.IMS != nil {
			if cancelMsg := buildIMSCancelFromInvite(ac.PendingOutINVITE); cancelMsg != nil {
				if err := lb.IMS.WriteProtected(cancelMsg); err != nil {
					s.logger.Warn("failed to send CANCEL to IMS P-CSCF",
						slog.String("line_id", ac.LineID),
						slog.String("ims_call_id", ac.IMSCallID),
						slog.String("err", err.Error()),
					)
				}
			}
		}
		if ac.PendingLANReq != nil && ac.LANPeer != nil {
			s.writeLocalSIP(ac.LANPeer, ua.BuildResponseFor(ac.PendingLANReq, 487, "Request Terminated"))
		}
		s.finalizeCallOnce(ac, "cancelled", "local hangup")
		s.notifyActiveCalls()
		return 200, "OK"
	}

	s.logger.Info("tearing down call from LAN side",
		slog.String("line_id", ac.LineID),
		slog.String("ims_call_id", ac.IMSCallID),
		slog.String("lan_call_id", ac.LANCallID),
		slog.String("peer_uri", ac.IMSPeerURI),
	)
	if ac.RTP != nil {
		ac.RTP.Close()
	}
	s.finalizeCallOnce(ac, "ended", "local hangup")
	s.notifyActiveCalls()
	s.sendIMSBYE(lb, ac.IMSPeerURI, ac.IMSFrom, ac.IMSTo, ac.IMSCallID, ac.IMSRoutes)
	return 200, "OK"
}

func (s *Server) teardownCallFromIMS(imsCallID string) {
	s.mu.Lock()
	ac := s.callsByIMS[imsCallID]
	if ac != nil {
		delete(s.callsByIMS, imsCallID)
		if ac.LANCallID != "" {
			delete(s.callsByLAN, ac.LANCallID)
		}
	}
	bc := s.browserSinks[imsCallID]
	delete(s.browserSinks, imsCallID)
	s.mu.Unlock()

	if bc != nil {
		bc.Close()
	}
	if ac == nil {
		if bc != nil {
			s.notifyActiveCalls()
		}
		return
	}

	if !ac.Answered && (ac.PendingIMSReq != nil || ac.PendingLANInv != nil) {
		s.logger.Info("inbound ringing call cancelled from IMS side",
			slog.String("line_id", ac.LineID),
			slog.String("ims_call_id", ac.IMSCallID),
			slog.String("lan_call_id", ac.LANCallID),
		)
		if ac.PendingLANRTP != nil {
			_ = ac.PendingLANRTP.Close()
		}
		if ac.LANPeer != nil && ac.PendingLANInv != nil {
			if cancelMsg := buildLANCancelFromInvite(ac.PendingLANInv); cancelMsg != nil {
				s.writeLocalSIP(ac.LANPeer, cancelMsg)
			}
		}
		s.finalizeCallOnce(ac, "missed", "caller cancelled")
		s.notifyActiveCalls()
		return
	}

	s.logger.Info("tearing down call from IMS side",
		slog.String("line_id", ac.LineID),
		slog.String("ims_call_id", ac.IMSCallID),
		slog.String("lan_call_id", ac.LANCallID),
		slog.String("peer_uri", ac.IMSPeerURI),
	)
	if ac.RTP != nil {
		ac.RTP.Close()
	}
	s.finalizeCallOnce(ac, "ended", "remote hangup")
	s.notifyActiveCalls()
	if ac.LANPeer != nil {
		lanTarget := ac.LANContact
		if lanTarget == "" {
			lanTarget = peerTargetURI(ac.LANPeer, "")
		}
		fromHdr, toHdr, cseq := ac.LANTo, ac.LANFrom, "1 BYE"
		if ac.Direction == "in" {
			// For an inbound IMS call the gateway initiated the LAN INVITE:
			// gateway's From/tag is the local side, LAN's To/tag is the remote side.
			fromHdr, toHdr, cseq = ac.LANFrom, ac.LANTo, "2 BYE"
		}
		bye := &ua.Message{
			Method:     "BYE",
			RequestURI: lanTarget,
		}
		bye.AddHeader("Via", peerViaHeader(ac.LANPeer, s.advertisedIP(), ua.NewBranch()))
		bye.AddHeader("From", fromHdr)
		bye.AddHeader("To", toHdr)
		bye.AddHeader("Call-ID", ac.LANCallID)
		bye.AddHeader("CSeq", cseq)
		s.writeLocalSIP(ac.LANPeer, bye)
	}
}

func (b *BrowserAudioCall) Close() {
	b.stopOnce.Do(func() {
		if b.imsUDP != nil {
			_ = b.imsUDP.Close()
		}
		if b.codec != nil {
			b.codec.Close()
		}
	})
}

func (s *Server) allocHostRTPSocket() (*net.UDPConn, uint16, error) {
	snap := s.cfgMgr.Snapshot()
	span := uint32(max(200, snap.SIP.RTPPortEnd-snap.SIP.RTPPortStart))
	base := uint32(max(10000, snap.SIP.RTPPortStart))

	for i := 0; i < 64; i++ {
		p := base + ((s.rtpNext.Add(2) - base) % span)
		p &= ^uint32(1) // even port for RTP per RFC 3550
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: int(p)})
		if err == nil {
			return conn, uint16(p), nil
		}
	}
	return nil, 0, fmt.Errorf("no free UDP RTP port")
}

func extractSIPUsername(s string) string {
	s = strings.TrimSpace(s)
	if l := strings.IndexByte(s, '<'); l >= 0 {
		if r := strings.IndexByte(s[l:], '>'); r > 1 {
			s = s[l+1 : l+r]
		}
	}
	s = strings.TrimPrefix(s, "sip:")
	s = strings.TrimPrefix(s, "sips:")
	s = strings.TrimPrefix(s, "tel:")
	if at := strings.IndexByte(s, '@'); at > 0 {
		s = s[:at]
	}
	if semi := strings.IndexByte(s, ';'); semi > 0 {
		s = s[:semi]
	}
	return strings.TrimSpace(s)
}

func extractContactOrDefault(msg *ua.Message, def string) string {
	ct := msg.Header("Contact")
	if l := strings.IndexByte(ct, '<'); l >= 0 {
		if r := strings.IndexByte(ct[l:], '>'); r > 1 {
			return ct[l+1 : l+r]
		}
	}
	return def
}
