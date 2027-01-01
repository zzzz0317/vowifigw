package epdg

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/eapaka"
	"github.com/zzzz0317/vowifigw/internal/epdg/esp"
	"github.com/zzzz0317/vowifigw/internal/epdg/ikev2"
	"github.com/zzzz0317/vowifigw/internal/epdg/netstack"
	"github.com/zzzz0317/vowifigw/internal/epdg/socks5"
	"github.com/zzzz0317/vowifigw/internal/hal"
)

// TunnelState represents the VoWiFi SWu ePDG tunnel lifecycle state.
type TunnelState string

const (
	StateIdle       TunnelState = "IDLE"
	StateResolving  TunnelState = "RESOLVING_EPDG"
	StateConnecting TunnelState = "CONNECTING_IKE"
	StateConnected  TunnelState = "CONNECTED"
	StateDown       TunnelState = "DOWN"
)

// StatusSnapshot exposes real-time ePDG tunnel diagnostics per SIM card.
type StatusSnapshot struct {
	State         TunnelState `json:"state"`
	EPDGFQDN      string      `json:"epdg_fqdn"`
	EPDGAddr      string      `json:"epdg_addr,omitempty"`
	ProxyMode     string      `json:"proxy_mode,omitempty"`
	ProxyAddr     string      `json:"proxy_addr,omitempty"`
	CPModeUsed    string      `json:"cp_mode_used,omitempty"`
	InnerIPv4     string      `json:"inner_ipv4,omitempty"`
	InnerIPv6     string      `json:"inner_ipv6,omitempty"`
	PCSCF         []string    `json:"pcscf,omitempty"`
	DNS           []string    `json:"dns,omitempty"`
	ReasonCode    string      `json:"reason_code,omitempty"`
	ReasonText    string      `json:"reason_text,omitempty"`
	BackoffUntil  *time.Time  `json:"backoff_until,omitempty"`
	EstablishedAt *time.Time  `json:"established_at,omitempty"`
	UpdatedAt     time.Time   `json:"updated_at"`
	ESPPacketsTX  uint64      `json:"esp_packets_tx"`
	ESPPacketsRX  uint64      `json:"esp_packets_rx"`
}

// CarrierCPPref seeds the CP address-family auto-discovery ladder for known carriers.
var CarrierCPPref = map[string]string{
	"302-220": "v6",   // Telus CA
	"234-15":  "dual", // Vodafone UK
	"234-30":  "v6",   // EE UK
	"234-33":  "v6",   // EE/CTExcel UK
}

// Tunnel manages an isolated userspace IKEv2/EAP-AKA + NAT-T ESP + gVisor VirtualNIC session for ONE SIM card.
type Tunnel struct {
	line    config.LineConfig
	global  config.EPDGConfig
	auth    hal.Authenticator
	logger  *slog.Logger
	onState func(StatusSnapshot)

	// Optional UDP dial/listen overrides for local port testing without privilege on UDP 500/4500
	ikePort  uint16
	nattPort uint16

	mu         sync.RWMutex
	status     StatusSnapshot
	proxyCfg   *config.SOCKS5Config
	udpConn    net.PacketConn
	remoteAddr *net.UDPAddr
	useNATT    bool // true when encapsulated on UDP 4500 (4-byte 0x00000000 non-ESP marker for IKE)

	spiI   uint64
	spiR   uint64
	msgID  uint32
	crypto *ikev2.CryptoSuite

	childIn     atomic.Pointer[esp.ChildSA]
	childInPrev atomic.Pointer[esp.ChildSA] // previous inbound SA kept briefly during seamless ESP rekey
	childOut    atomic.Pointer[esp.ChildSA]
	cpModeUsed  string
	vnic        *netstack.VirtualNIC

	ikeRxCh    chan []byte
	lastRxUnix atomic.Int64
	txCount    atomic.Uint64
	rxCount    atomic.Uint64
	fragSeq    atomic.Uint32

	stopOnce sync.Once
	stopCh   chan struct{}
	doneCh   chan struct{}
}

type TunnelOptions struct {
	Line     config.LineConfig
	Global   config.EPDGConfig
	Auth     hal.Authenticator
	Logger   *slog.Logger
	OnState  func(StatusSnapshot)
	IKEPort  uint16 // Defaults to 500
	NATTPort uint16 // Defaults to 4500
}

func NewTunnel(opts TunnelOptions) *Tunnel {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.IKEPort == 0 {
		opts.IKEPort = 500
	}
	if opts.NATTPort == 0 {
		opts.NATTPort = 4500
	}
	t := &Tunnel{
		line:     opts.Line,
		global:   opts.Global,
		auth:     opts.Auth,
		logger:   opts.Logger,
		onState:  opts.OnState,
		ikePort:  opts.IKEPort,
		nattPort: opts.NATTPort,
		ikeRxCh:  make(chan []byte, 64),
		stopCh:   make(chan struct{}),
		doneCh:   make(chan struct{}),
		status: StatusSnapshot{
			State:     StateIdle,
			EPDGFQDN:  opts.Line.EPDGFQDN(),
			UpdatedAt: time.Now().UTC(),
		},
	}
	return t
}

func (t *Tunnel) Status() StatusSnapshot {
	t.mu.RLock()
	defer t.mu.RUnlock()
	st := t.status
	st.ESPPacketsTX = t.txCount.Load()
	st.ESPPacketsRX = t.rxCount.Load()
	return st
}

// VirtualNIC returns the per-SIM userspace network stack once CONNECTED.
func (t *Tunnel) VirtualNIC() *netstack.VirtualNIC {
	t.mu.RLock()
	defer t.mu.RUnlock()
	return t.vnic
}

func (t *Tunnel) updateStatus(mut func(*StatusSnapshot)) {
	t.mu.Lock()
	mut(&t.status)
	t.status.UpdatedAt = time.Now().UTC()
	snap := t.status
	t.mu.Unlock()
	if t.onState != nil {
		t.onState(snap)
	}
}

// EstablishAndServe resolves the carrier ePDG asynchronously, negotiates IKEv2 + EAP-AKA
// (walking the CP address-family auto-discovery ladder if cp_mode == "auto"), brings up
// the userspace ESP + gVisor VirtualNIC, and runs NAT-T keepalives & DPD liveness checks until ctx is cancelled or fatal failure.
func (t *Tunnel) EstablishAndServe(ctx context.Context) error {
	defer close(t.doneCh)

	proxyCfg, perr := config.ResolveLineSOCKS5(t.global, t.line)
	if perr != nil {
		t.failStatus("proxy_config_error", perr.Error())
		return perr
	}
	t.mu.Lock()
	t.proxyCfg = proxyCfg
	t.mu.Unlock()

	pMode := "direct"
	pAddr := ""
	if proxyCfg != nil {
		pMode = "socks5"
		pAddr = proxyCfg.Address
	}

	fqdn := t.line.EPDGFQDN()
	t.updateStatus(func(s *StatusSnapshot) {
		s.State = StateResolving
		s.EPDGFQDN = fqdn
		s.ProxyMode = pMode
		s.ProxyAddr = pAddr
		s.ReasonCode = ""
		s.ReasonText = ""
	})

	var epdgIP netip.Addr
	var err error
	if proxyCfg != nil {
		rCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		epdgIP, _, err = socks5.ResolveHost(rCtx, socks5.FromConfig(*proxyCfg), fqdn)
		cancel()
		if err != nil {
			var proxyErr *socks5.ProxyError
			if errors.As(err, &proxyErr) {
				t.failStatus("proxy_error", fmt.Sprintf("SOCKS5 proxy error resolving %s: %v", fqdn, err))
			} else {
				t.failStatus("epdg_unresolved", fmt.Sprintf("cannot resolve ePDG %s via SOCKS5: %v", fqdn, err))
			}
			return err
		}
		t.logger.Info("resolved carrier ePDG via SOCKS5",
			slog.String("epdg_fqdn", fqdn),
			slog.String("epdg_ip", epdgIP.String()),
			slog.String("proxy", proxyCfg.Address),
		)
	} else {
		epdgIP, err = resolveEPDGDirect(ctx, fqdn)
		if err != nil {
			t.failStatus("epdg_unresolved", fmt.Sprintf("cannot resolve ePDG %s: %v", fqdn, err))
			return err
		}
		t.logger.Info("resolved carrier ePDG", slog.String("epdg_fqdn", fqdn), slog.String("epdg_ip", epdgIP.String()))
	}

	ladder := t.cpDiscoveryLadder()
	var lastErr error
	for _, cpMode := range ladder {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := t.attachOnceWithCP(ctx, epdgIP, cpMode)
		if err == nil {
			return t.serveDataAndLiveness(ctx)
		}
		lastErr = err
		t.cleanupAttempt(true)
		// Only continue walking the CP ladder if EAP succeeded and only the PDN CP/address-family was rejected!
		if !errors.Is(err, errCPFamilyRejected) {
			return err
		}
		t.logger.Info("CP family rejected by ePDG, trying next family in ladder",
			slog.String("rejected_cp", cpMode),
			slog.String("err", err.Error()),
		)
	}
	return lastErr
}

var (
	errCPFamilyRejected = errors.New("ePDG rejected CP address family or omitted P-CSCF")
	errPeerDeletedIKE   = errors.New("ePDG deleted IKE SA")
	errIKESessionClosed = errors.New("IKE SA session closed")
)

func isFatalTunnelErr(err error) bool {
	return errors.Is(err, errPeerDeletedIKE) ||
		errors.Is(err, errIKESessionClosed) ||
		errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

func (t *Tunnel) isStopped() bool {
	select {
	case <-t.stopCh:
		return true
	default:
		return false
	}
}

func (t *Tunnel) nextMsgID() uint32 {
	t.mu.Lock()
	t.msgID++
	id := t.msgID
	t.mu.Unlock()
	return id
}

func (t *Tunnel) ikeSession() (*ikev2.CryptoSuite, uint64, uint64) {
	t.mu.RLock()
	cs, spiI, spiR := t.crypto, t.spiI, t.spiR
	t.mu.RUnlock()
	return cs, spiI, spiR
}

func (t *Tunnel) cpDiscoveryLadder() []string {
	mode := strings.ToLower(strings.TrimSpace(t.line.CPMode))
	if mode == "v6" || mode == "v4" || mode == "dual" {
		return []string{mode}
	}
	var order []string
	key1 := fmt.Sprintf("%s-%s", t.line.MCC, t.line.MNC)
	if pref, ok := CarrierCPPref[key1]; ok {
		order = append(order, pref)
	}
	for _, m := range []string{"v6", "dual", "v4"} {
		found := false
		for _, ex := range order {
			if ex == m {
				found = true
				break
			}
		}
		if !found {
			order = append(order, m)
		}
	}
	return order
}

func resolveEPDGDirect(ctx context.Context, host string) (netip.Addr, error) {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip, nil
	}
	rCtx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(rCtx, "ip4", host)
	if err != nil {
		addrs, err = net.DefaultResolver.LookupNetIP(rCtx, "ip", host)
		if err != nil {
			return netip.Addr{}, err
		}
	}
	if len(addrs) == 0 {
		return netip.Addr{}, fmt.Errorf("no IP records for %s", host)
	}
	return addrs[0], nil
}

func (t *Tunnel) attachOnceWithCP(ctx context.Context, epdgIP netip.Addr, cpMode string) error {
	t.updateStatus(func(s *StatusSnapshot) {
		s.State = StateConnecting
		s.EPDGAddr = epdgIP.String()
		s.CPModeUsed = cpMode
	})

	// Open either a SOCKS5 UDP ASSOCIATE relay or a direct ephemeral UDP socket (avoids colliding across concurrent SIM cards)
	t.mu.RLock()
	proxyCfg := t.proxyCfg
	t.mu.RUnlock()

	var conn net.PacketConn
	var err error
	if proxyCfg != nil {
		conn, err = socks5.DialUDPAssociate(ctx, socks5.FromConfig(*proxyCfg))
		if err != nil {
			t.failStatus("proxy_error", fmt.Sprintf("SOCKS5 UDP ASSOCIATE failed (%s): %v", proxyCfg.Address, err))
			return err
		}
	} else {
		bindNet := "udp4"
		if epdgIP.Is6() {
			bindNet = "udp6"
		}
		conn, err = net.ListenUDP(bindNet, nil)
		if err != nil {
			t.failStatus("tunnel_network", fmt.Sprintf("bind UDP socket: %v", err))
			return err
		}
	}
	var spiBytes [8]byte
	_, _ = rand.Read(spiBytes[:])
	spiI := binary.BigEndian.Uint64(spiBytes[:])

	t.mu.Lock()
	t.udpConn = conn
	t.remoteAddr = &net.UDPAddr{IP: net.IP(epdgIP.AsSlice()), Port: int(t.ikePort)}
	t.useNATT = (t.ikePort == t.nattPort)
	t.spiI = spiI
	t.spiR = 0
	t.crypto = nil
	t.msgID = 0
	t.mu.Unlock()

	// Start dedicated socket demuxer (routes ESP packets to VirtualNIC and IKE packets to t.ikeRxCh)
	rxStop := make(chan struct{})
	go t.socketReadLoop(conn, rxStop)

	// Step 1: IKE_SA_INIT (with DH Group 14 MODP-2048 fallback to Group 2 if INVALID_KE_PAYLOAD)
	dhGroup := uint16(ikev2.DH_MODP_2048)
	dhKP, err := ikev2.GenerateDH(dhGroup)
	if err != nil {
		close(rxStop)
		return err
	}
	ni := make([]byte, 32)
	_, _ = rand.Read(ni)

	var localPort uint16
	if ua, ok := conn.LocalAddr().(*net.UDPAddr); ok && ua != nil {
		localPort = uint16(ua.Port)
	}
	var localAP netip.AddrPort
	if proxyCfg != nil {
		// Avoid probing host routes toward carrier IP when tunnel traffic must stay behind SOCKS5.
		if epdgIP.Is6() {
			localAP = netip.AddrPortFrom(netip.IPv6Loopback(), localPort)
		} else {
			localAP = netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), localPort)
		}
	} else {
		localAP = discoverOutboundAddrPort(epdgIP, localPort)
	}
	remoteAP := netip.AddrPortFrom(epdgIP, t.ikePort)

	initProposals := defaultIKEProposals()
	initPayloads := []ikev2.RawPayload{
		ikev2.BuildSAPayload(initProposals),
		ikev2.BuildKEPayload(dhGroup, dhKP.Pub),
		{Type: ikev2.PayloadNonce, Body: ni},
		ikev2.BuildNotifyPayload(0, nil, ikev2.NotifyNATDetectionSourceIP, ikev2.ComputeNATDetectionHash(spiI, 0, localAP)),
		ikev2.BuildNotifyPayload(0, nil, ikev2.NotifyNATDetectionDestinationIP, ikev2.ComputeNATDetectionHash(spiI, 0, remoteAP)),
		ikev2.BuildNotifyPayload(0, nil, ikev2.NotifyIKEv2FragmentationSupp, nil),
	}
	initReqBytes := ikev2.BuildCleartextMessage(spiI, 0, ikev2.ExchIKESAInit, ikev2.FlagInitiator, 0, initPayloads)

	initRespRaw, err := t.exchangeIKECleartext(ctx, initReqBytes, 0)
	if err != nil {
		close(rxStop)
		t.failStatus("tunnel_network", fmt.Sprintf("no response from ePDG %s during IKE_SA_INIT: %v", epdgIP, err))
		return err
	}

	initHdr, respPayloads, err := parseCleartextMessage(initRespRaw)
	if err != nil {
		close(rxStop)
		t.failStatus("tunnel_proposal", err.Error())
		return err
	}
	spiR := initHdr.SPIr

	// Check for unauthenticated error notifies (NO_PROPOSAL_CHOSEN / INVALID_KE_PAYLOAD)
	var chosenSA []ikev2.Proposal
	var peerKE []byte
	var nr []byte
	peerFragSupp := false
	for _, p := range respPayloads {
		switch p.Type {
		case ikev2.PayloadSA:
			chosenSA, _ = ikev2.ParseSAPayload(p.Body)
		case ikev2.PayloadKE:
			if len(p.Body) > 4 {
				peerKE = p.Body[4:]
			}
		case ikev2.PayloadNonce:
			nr = p.Body
		case ikev2.PayloadNotify:
			_, nt, _, ndata, ok := ikev2.ParseNotifyPayload(p.Body)
			if !ok {
				continue
			}
			if nt == ikev2.NotifyIKEv2FragmentationSupp {
				peerFragSupp = true
			} else if nt == ikev2.NotifyNoProposalChosen {
				close(rxStop)
				t.failStatus("tunnel_proposal", "ePDG rejected IKE_SA_INIT proposal (NO_PROPOSAL_CHOSEN)")
				return fmt.Errorf("ePDG returned NO_PROPOSAL_CHOSEN")
			} else if nt == ikev2.NotifyInvalidKEPayload && len(ndata) == 2 {
				close(rxStop)
				reqGrp := binary.BigEndian.Uint16(ndata)
				t.failStatus("tunnel_proposal", fmt.Sprintf("ePDG requested DH group %d", reqGrp))
				return fmt.Errorf("ePDG returned INVALID_KE_PAYLOAD (group %d)", reqGrp)
			}
		}
	}

	if len(chosenSA) == 0 || len(peerKE) == 0 || len(nr) == 0 {
		close(rxStop)
		t.failStatus("tunnel_proposal", "incomplete IKE_SA_INIT response from ePDG")
		return fmt.Errorf("incomplete IKE_SA_INIT response")
	}

	cs, err := buildCryptoFromProposal(chosenSA[0])
	if err != nil {
		close(rxStop)
		t.failStatus("tunnel_proposal", err.Error())
		return err
	}
	sharedDH, err := dhKP.ComputeShared(peerKE)
	if err != nil {
		close(rxStop)
		t.failStatus("tunnel_proposal", err.Error())
		return err
	}
	cs.DeriveIKESAKeys(ni, nr, sharedDH, spiI, spiR)

	// Float to NAT-T port 4500 for IKE_AUTH per RFC 7296 §2.23 (standard VoWiFi SWu behaviour)
	t.mu.Lock()
	if t.isStopped() {
		t.mu.Unlock()
		close(rxStop)
		return errIKESessionClosed
	}
	t.spiR = spiR
	t.crypto = cs
	t.remoteAddr = &net.UDPAddr{IP: net.IP(epdgIP.AsSlice()), Port: int(t.nattPort)}
	t.useNATT = true
	t.mu.Unlock()

	maxFrag := 0
	if peerFragSupp {
		maxFrag = 1200
	}

	// Step 2: First IKE_AUTH (IDi, IDr, SAi2, TSi, TSr, CP(CFG_REQUEST), Notify(EAP_ONLY / INITIAL_CONTACT / DEVICE_IDENTITY?))
	var childSPIiBytes [4]byte
	_, _ = rand.Read(childSPIiBytes[:])
	childSPIi := binary.BigEndian.Uint32(childSPIiBytes[:])

	nai := t.line.EAPNAI()
	idiPayload := ikev2.BuildIDPayload(ikev2.PayloadIDi, ikev2.ID_RFC822_ADDR, []byte(nai))
	idrPayload := ikev2.BuildIDPayload(ikev2.PayloadIDr, ikev2.ID_FQDN, []byte(t.line.IDrValue()))
	childProposals := defaultESPProposals(childSPIiBytes[:])

	auth1Payloads := []ikev2.RawPayload{
		idiPayload,
		ikev2.BuildNotifyPayload(0, nil, ikev2.NotifyInitialContact, nil),
		idrPayload,
		ikev2.BuildCPRequest(cpMode),
		ikev2.BuildSAPayload(childProposals),
		ikev2.BuildWildcardTS(ikev2.PayloadTSi, cpMode),
		ikev2.BuildWildcardTS(ikev2.PayloadTSr, cpMode),
	}

	msgID := t.nextMsgID()
	_, authRespPayloads, err := t.exchangeIKEEncrypted(ctx, ikev2.ExchIKEAuth, msgID, auth1Payloads, maxFrag)
	if err != nil {
		close(rxStop)
		t.failStatus("tunnel_network", fmt.Sprintf("IKE_AUTH timeout/error: %v", err))
		return err
	}

	// Step 3: EAP-AKA multi-round loop (and answer 3GPP DEVICE_IDENTITY if requested by ePDG!)
	eapSess := eapaka.NewSession(nai, t.auth)
	eapRound := 0
	var peerIDrBody []byte
	for _, p := range authRespPayloads {
		if p.Type == ikev2.PayloadIDr {
			if !t.validatePeerIDR(p.Body, idrPayload.Body) {
				close(rxStop)
				t.failStatus("tunnel_sim_auth", "invalid ePDG IDr: expected a non-empty FQDN")
				return fmt.Errorf("invalid ePDG IDr")
			}
			peerIDrBody = p.Body
		}
	}

	for {
		eapRound++
		if eapRound > 10 {
			close(rxStop)
			t.failStatus("tunnel_sim_auth", "exceeded maximum EAP-AKA rounds")
			return fmt.Errorf("too many EAP rounds")
		}

		var eapPkt []byte
		var wantDevIdentity bool
		for _, p := range authRespPayloads {
			switch p.Type {
			case ikev2.PayloadIDr:
				if !t.validatePeerIDR(p.Body, idrPayload.Body) {
					close(rxStop)
					t.failStatus("tunnel_sim_auth", "invalid ePDG IDr: expected a non-empty FQDN")
					return fmt.Errorf("invalid ePDG IDr")
				}
				peerIDrBody = p.Body
			case ikev2.PayloadEAP:
				eapPkt = p.Body
			case ikev2.PayloadNotify:
				_, nt, _, ndata, ok := ikev2.ParseNotifyPayload(p.Body)
				if !ok {
					continue
				}
				if nt == ikev2.Notify3GPPDeviceIdentity {
					wantDevIdentity = true
				} else if nt == ikev2.NotifyAuthenticationFailed {
					close(rxStop)
					if eapRound == 1 && len(eapPkt) == 0 {
						t.failStatus("tunnel_not_authorized", "ePDG refused identity before EAP-AKA challenge (SIM not provisioned for VoWiFi or geo-IP blocked)")
						return fmt.Errorf("ePDG AUTHENTICATION_FAILED before EAP challenge")
					}
					t.failStatus("tunnel_sim_auth", "ePDG rejected EAP-AKA authentication")
					return fmt.Errorf("ePDG AUTHENTICATION_FAILED")
				} else if nt < 16384 {
					// Error notify
					close(rxStop)
					_ = ndata
					t.failStatus("tunnel_sim_auth", fmt.Sprintf("ePDG error notify %d during EAP", nt))
					return fmt.Errorf("ePDG error notify %d", nt)
				}
			}
		}

		if len(eapPkt) == 0 {
			close(rxStop)
			t.failStatus("tunnel_sim_auth", "missing EAP payload in IKE_AUTH response")
			return fmt.Errorf("missing EAP payload")
		}

		eapOut, done, eerr := eapSess.Step(ctx, eapPkt)
		if eerr != nil {
			close(rxStop)
			t.failStatus("tunnel_sim_auth", eerr.Error())
			return eerr
		}

		var nextPayloads []ikev2.RawPayload
		if wantDevIdentity {
			if devBytes := ikev2.Encode3GPPDeviceIdentity(t.line.IMEI, t.line.IMEISV); len(devBytes) > 0 {
				nextPayloads = append(nextPayloads, ikev2.BuildNotifyPayload(0, nil, ikev2.Notify3GPPDeviceIdentity, devBytes))
			}
		}

		if done {
			// Step 4: EAP-Success received! Send final IKE_AUTH with AUTH payload derived from MSK
			authMIC := cs.ComputeAUTH(eapSess.MSK(), initReqBytes, nr, idiPayload.Body, true)
			nextPayloads = append([]ikev2.RawPayload{ikev2.BuildAUTHPayload(ikev2.AuthMethodSharedKeyMIC, authMIC)}, nextPayloads...)
			msgID := t.nextMsgID()
			_, finalPayloads, ferr := t.exchangeIKEEncrypted(ctx, ikev2.ExchIKEAuth, msgID, nextPayloads, maxFrag)
			if ferr != nil {
				close(rxStop)
				t.failStatus("tunnel_network", ferr.Error())
				return ferr
			}
			return t.installFinalSession(finalSessionInput{
				payloads:    finalPayloads,
				cpMode:      cpMode,
				childSPIi:   childSPIi,
				ni:          ni,
				nr:          nr,
				initRespRaw: initRespRaw,
				expectedIDR: idrPayload.Body,
				peerIDR:     peerIDrBody,
				msk:         eapSess.MSK(),
			})
		}

		nextPayloads = append([]ikev2.RawPayload{{Type: ikev2.PayloadEAP, Body: eapOut}}, nextPayloads...)
		msgID := t.nextMsgID()
		_, authRespPayloads, err = t.exchangeIKEEncrypted(ctx, ikev2.ExchIKEAuth, msgID, nextPayloads, maxFrag)
		if err != nil {
			close(rxStop)
			t.failStatus("tunnel_network", err.Error())
			return err
		}
	}
}

type finalSessionInput struct {
	payloads    []ikev2.RawPayload
	cpMode      string
	childSPIi   uint32
	ni          []byte
	nr          []byte
	initRespRaw []byte
	expectedIDR []byte
	peerIDR     []byte
	msk         []byte
}

// validatePeerIDR ensures the ePDG supplied a syntactically valid IDr. The
// actual identity is authenticated cryptographically by the AUTH payload
// computed over the exact IDr bytes; real carriers may use a different APN
// spelling/FQDN than the UE requested, so strict string equality is not
// enforced here.
func (t *Tunnel) validatePeerIDR(body, requestedIDR []byte) bool {
	idType, data, ok := ikev2.ParseIDPayload(body)
	if !ok || idType != ikev2.ID_FQDN || strings.TrimSpace(string(data)) == "" {
		return false
	}
	t.logger.Debug("received ePDG IDr",
		slog.String("id", string(data)),
		slog.Bool("matches_requested_apn", ikev2.MatchIDPayload(body, requestedIDR)),
	)
	return true
}

func (t *Tunnel) installFinalSession(in finalSessionInput) error {
	var cpCfg ikev2.CPConfig
	var hasCP bool
	var childProps []ikev2.Proposal
	var hasAUTH bool
	var authMethod byte
	var authData []byte
	cpMode := in.cpMode
	childSPIi := in.childSPIi
	ni, nr := in.ni, in.nr
	peerIDR := append([]byte(nil), in.peerIDR...)

	for _, p := range in.payloads {
		switch p.Type {
		case ikev2.PayloadAUTH:
			if hasAUTH {
				t.failStatus("tunnel_sim_auth", "ePDG returned duplicate AUTH payloads")
				return fmt.Errorf("ePDG returned duplicate AUTH payloads")
			}
			method, data, ok := ikev2.ParseAUTHPayload(p.Body)
			if !ok {
				t.failStatus("tunnel_sim_auth", "malformed ePDG AUTH payload")
				return fmt.Errorf("malformed ePDG AUTH payload")
			}
			hasAUTH = true
			authMethod = method
			authData = append([]byte(nil), data...)
		case ikev2.PayloadIDr:
			if !t.validatePeerIDR(p.Body, in.expectedIDR) {
				t.failStatus("tunnel_sim_auth", "invalid ePDG IDr: expected a non-empty FQDN")
				return fmt.Errorf("invalid ePDG IDr")
			}
			peerIDR = append([]byte(nil), p.Body...)
		case ikev2.PayloadCP:
			if parsed, err := ikev2.ParseCPReply(p.Body); err == nil {
				cpCfg = parsed
				hasCP = true
			}
		case ikev2.PayloadSA:
			childProps, _ = ikev2.ParseSAPayload(p.Body)
		case ikev2.PayloadNotify:
			_, nt, _, _, ok := ikev2.ParseNotifyPayload(p.Body)
			if !ok {
				continue
			}
			if nt == ikev2.NotifyInternalAddressFailure || nt == ikev2.NotifyFailedCPRequired ||
				nt == ikev2.NotifyTSUnacceptable || nt == ikev2.NotifyNoProposalChosen ||
				(nt >= 16370 && nt < 16384) {
				return fmt.Errorf("%w: notify %d", errCPFamilyRejected, nt)
			}
			if nt < 16384 {
				t.failStatus("tunnel_sim_auth", fmt.Sprintf("final IKE_AUTH rejected with Notify %d", nt))
				return fmt.Errorf("final IKE_AUTH error notify %d", nt)
			}
		}
	}

	cs, _, spiR := t.ikeSession()
	if !hasAUTH || len(peerIDR) == 0 || cs == nil || spiR == 0 {
		t.failStatus("tunnel_sim_auth", "incomplete final IKE_AUTH: missing AUTH, IDr, or IKE keys")
		return fmt.Errorf("incomplete final IKE_AUTH: missing AUTH, IDr, or IKE keys")
	}
	if authMethod != ikev2.AuthMethodSharedKeyMIC || len(in.msk) < 32 {
		t.failStatus("tunnel_sim_auth", "unsupported or missing EAP ePDG authentication method")
		return fmt.Errorf("unsupported or missing EAP ePDG authentication method")
	}
	expectedAUTH := cs.ComputeAUTH(in.msk, in.initRespRaw, ni, peerIDR, false)
	if len(authData) != len(expectedAUTH) || subtle.ConstantTimeCompare(authData, expectedAUTH) != 1 {
		t.failStatus("tunnel_sim_auth", "ePDG AUTH verification failed")
		return fmt.Errorf("ePDG AUTH verification failed")
	}

	if !hasCP || len(childProps) == 0 || len(childProps[0].SPI) != 4 {
		return fmt.Errorf("%w: missing CP or Child SA in final IKE_AUTH", errCPFamilyRejected)
	}
	t.logger.Info("ePDG assigned CP configuration",
		slog.String("cp_mode", cpMode),
		slog.String("ipv4", sAddr(cpCfg.IPv4)),
		slog.String("ipv6", sAddr(cpCfg.IPv6)),
		slog.Any("pcscf", formatAddrs(cpCfg.PCSCF)),
		slog.Any("dns", formatAddrs(cpCfg.DNS)),
	)
	if !cpCfg.IPv4.IsValid() && !cpCfg.IPv6.IsValid() {
		return fmt.Errorf("%w: ePDG assigned neither IPv4 nor IPv6 inner address", errCPFamilyRejected)
	}
	if len(cpCfg.PCSCF) == 0 && t.line.CPMode == "auto" {
		// In auto discovery mode (e.g. Telus on dual), an attach with zero P-CSCFs is unusable for IMS
		return fmt.Errorf("%w: ePDG returned no P-CSCF for CP mode %s", errCPFamilyRejected, cpMode)
	}

	childSPIr := binary.BigEndian.Uint32(childProps[0].SPI)
	encrID, encrBytes, integID, integBytes, err := extractESPTransformSizes(childProps[0])
	if err != nil {
		return err
	}

	encrI, integI, encrR, integR := cs.DeriveChildSAKeys(ni, nr, nil, encrBytes, integBytes)

	outSA := &esp.ChildSA{
		SPI:      childSPIr, // outbound ESP packets carry responder's SPI!
		EncrID:   encrID,
		IntegID:  integID,
		EncrKey:  encrI,
		IntegKey: integI,
	}
	inSA := &esp.ChildSA{
		SPI:      childSPIi, // inbound ESP packets carry our initiator SPI!
		EncrID:   encrID,
		IntegID:  integID,
		EncrKey:  encrR,
		IntegKey: integR,
	}

	t.childOut.Store(outSA)
	t.childIn.Store(inSA)

	vnic, err := netstack.New(netstack.Config{
		MTU:              t.effectiveTunMTU(),
		IPv4:             cpCfg.IPv4,
		IPv6:             cpCfg.IPv6,
		OnOutboundPacket: t.sendInnerIPOverESP,
	})
	if err != nil {
		return err
	}

	t.mu.Lock()
	if t.isStopped() {
		t.mu.Unlock()
		_ = vnic.Close()
		return errIKESessionClosed
	}
	t.vnic = vnic
	t.cpModeUsed = cpMode
	t.mu.Unlock()

	now := time.Now().UTC()
	var pcscfs, dnss []string
	for _, a := range cpCfg.PCSCF {
		pcscfs = append(pcscfs, a.String())
	}
	for _, a := range cpCfg.DNS {
		dnss = append(dnss, a.String())
	}

	t.updateStatus(func(s *StatusSnapshot) {
		s.State = StateConnected
		s.CPModeUsed = cpMode
		if cpCfg.IPv4.IsValid() {
			s.InnerIPv4 = cpCfg.IPv4.String()
		}
		if cpCfg.IPv6.IsValid() {
			s.InnerIPv6 = cpCfg.IPv6.String()
		}
		s.PCSCF = pcscfs
		s.DNS = dnss
		s.EstablishedAt = &now
		s.ReasonCode = "ok"
		s.ReasonText = "VoWiFi ePDG IPsec tunnel connected"
	})

	t.logger.Info("VoWiFi ePDG tunnel CONNECTED",
		slog.String("cp_mode", cpMode),
		slog.String("inner_v4", sAddr(cpCfg.IPv4)),
		slog.String("inner_v6", sAddr(cpCfg.IPv6)),
		slog.Any("pcscf", pcscfs),
	)
	return nil
}

func (t *Tunnel) effectiveTunMTU() int {
	mtu := t.global.TunMTU
	if mtu <= 0 {
		mtu = 1360
	}
	t.mu.RLock()
	proxied := t.proxyCfg != nil
	t.mu.RUnlock()
	if proxied && mtu > 1320 {
		return 1320
	}
	return mtu
}

func (t *Tunnel) sendInnerIPOverESP(innerIP []byte) {
	sa := t.childOut.Load()
	if sa == nil {
		return
	}
	maxInner := t.effectiveTunMTU()
	frags := esp.FragmentInnerIP(innerIP, maxInner, t.fragSeq.Add(1))
	if len(frags) > 1 {
		t.logger.Debug("fragmented oversized inner IP packet before ESP encapsulation",
			slog.Int("orig_len", len(innerIP)),
			slog.Int("mtu", maxInner),
			slog.Int("frags", len(frags)),
		)
	}
	t.mu.RLock()
	conn := t.udpConn
	rem := t.remoteAddr
	t.mu.RUnlock()
	if conn == nil || rem == nil {
		return
	}
	for _, f := range frags {
		espPkt, err := sa.Encapsulate(f)
		if err != nil {
			t.logger.Warn("ESP encapsulate failed",
				slog.Int("len", len(f)),
				slog.String("err", err.Error()),
			)
			continue
		}
		if _, err := conn.WriteTo(espPkt, rem); err != nil {
			t.logger.Warn("ESP UDP send failed",
				slog.String("remote", rem.String()),
				slog.Int("len", len(espPkt)),
				slog.String("err", err.Error()),
			)
		} else {
			t.txCount.Add(1)
		}
	}
}

func (t *Tunnel) socketReadLoop(conn net.PacketConn, stopCh <-chan struct{}) {
	buf := make([]byte, 65535)
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			select {
			case <-stopCh:
				return
			case <-t.stopCh:
				return
			default:
				return
			}
		}
		if n <= 0 {
			continue
		}
		if !t.allowedIKESource(from) {
			t.logger.Debug("dropped packet from unexpected IKE peer",
				slog.String("source", fmt.Sprint(from)),
			)
			continue
		}
		t.lastRxUnix.Store(time.Now().Unix())
		// 1-byte 0xFF NAT-T keepalive
		if n == 1 && buf[0] == 0xFF {
			continue
		}

		pkt := buf[:n]
		t.mu.RLock()
		natt := t.useNATT
		vnic := t.vnic
		t.mu.RUnlock()

		if natt && n >= 4 && pkt[0] == 0 && pkt[1] == 0 && pkt[2] == 0 && pkt[3] == 0 {
			// UDP 4500 Non-ESP Marker -> IKEv2 message!
			ikeBytes := append([]byte(nil), pkt[4:]...)
			select {
			case t.ikeRxCh <- ikeBytes:
			default:
			}
			continue
		}

		// If not on NAT-T (UDP 500), everything is IKEv2
		if !natt {
			ikeBytes := append([]byte(nil), pkt...)
			select {
			case t.ikeRxCh <- ikeBytes:
			default:
			}
			continue
		}

		// Otherwise on UDP 4500 without 4 zero bytes -> ESP Data Packet!
		if vnic != nil && len(pkt) >= 8 {
			rxSPI := binary.BigEndian.Uint32(pkt[0:4])
			inSA := t.childIn.Load()
			if inSA != nil && inSA.SPI == rxSPI {
				if inner, _, derr := inSA.Decapsulate(pkt); derr == nil {
					t.rxCount.Add(1)
					vnic.InjectInbound(inner)
				} else {
					t.logger.Debug("ESP decapsulate failed on active inbound SA",
						slog.String("rx_spi", fmt.Sprintf("0x%08x", rxSPI)),
						slog.Int("len", len(pkt)),
						slog.String("err", derr.Error()),
					)
				}
			} else if prevSA := t.childInPrev.Load(); prevSA != nil && prevSA.SPI == rxSPI {
				if inner, _, derr := prevSA.Decapsulate(pkt); derr == nil {
					t.rxCount.Add(1)
					vnic.InjectInbound(inner)
				} else {
					t.logger.Debug("ESP decapsulate failed on previous inbound SA",
						slog.String("rx_spi", fmt.Sprintf("0x%08x", rxSPI)),
						slog.Int("len", len(pkt)),
						slog.String("err", derr.Error()),
					)
				}
			} else {
				curSPI := "<nil>"
				if inSA != nil {
					curSPI = fmt.Sprintf("0x%08x", inSA.SPI)
				}
				t.logger.Debug("dropped inbound ESP packet with unknown SPI",
					slog.String("rx_spi", fmt.Sprintf("0x%08x", rxSPI)),
					slog.String("cur_spi", curSPI),
					slog.Int("len", len(pkt)),
				)
			}
		}
	}
}

func (t *Tunnel) allowedIKESource(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	host, portStr, err := net.SplitHostPort(addr.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	port, err := strconv.Atoi(portStr)
	if ip == nil || err != nil {
		return false
	}
	t.mu.RLock()
	remote := t.remoteAddr
	ikePort := int(t.ikePort)
	nattPort := int(t.nattPort)
	t.mu.RUnlock()
	if remote == nil || !ip.Equal(remote.IP) {
		return false
	}
	return port == remote.Port || port == ikePort || port == nattPort
}

func (t *Tunnel) serveDataAndLiveness(ctx context.Context) error {
	kaPeriod := t.global.NATKeepaliveInterval
	if kaPeriod <= 0 {
		kaPeriod = 20 * time.Second
	}
	dpdPeriod := t.global.DPDInterval
	if dpdPeriod <= 0 {
		dpdPeriod = 25 * time.Second
	}
	rekeyPeriod := t.global.ESPRekeyInterval
	if rekeyPeriod <= 0 {
		rekeyPeriod = 30 * time.Minute
	}

	kaTicker := time.NewTicker(kaPeriod)
	dpdTicker := time.NewTicker(dpdPeriod)
	rekeyTicker := time.NewTicker(rekeyPeriod)
	defer kaTicker.Stop()
	defer dpdTicker.Stop()
	defer rekeyTicker.Stop()

	t.lastRxUnix.Store(time.Now().Unix())

	for {
		select {
		case <-ctx.Done():
			t.Close()
			return ctx.Err()
		case <-t.stopCh:
			return nil

		case ikePkt := <-t.ikeRxCh:
			if err := t.handleInboundInformational(ikePkt); err != nil {
				if t.isStopped() && ctx.Err() == nil {
					return nil
				}
				return err
			}

		case <-kaTicker.C:
			t.mu.RLock()
			conn, rem, natt := t.udpConn, t.remoteAddr, t.useNATT
			t.mu.RUnlock()
			if conn != nil && rem != nil && natt {
				if _, err := conn.WriteTo([]byte{0xFF}, rem); err != nil {
					t.logger.Warn("NAT-T keepalive send failed",
						slog.String("remote", rem.String()),
						slog.String("err", err.Error()),
					)
				}
			}

		case <-dpdTicker.C:
			idleSec := time.Now().Unix() - t.lastRxUnix.Load()
			if idleSec < int64(dpdPeriod.Seconds()) {
				continue
			}
			// Send empty INFORMATIONAL liveness/DPD check (RFC 7296 / 3GPP TS 24.302 §7.2.2A)
			msgID := t.nextMsgID()
			t.logger.Debug("sending ePDG DPD liveness probe",
				slog.Int64("idle_sec", idleSec),
				slog.Uint64("msg_id", uint64(msgID)),
			)
			dpdStart := time.Now()
			if _, _, err := t.exchangeIKEEncrypted(ctx, ikev2.ExchInformational, msgID, nil, 0); err != nil {
				if t.isStopped() {
					return ctx.Err()
				}
				if ctx.Err() != nil {
					t.Close()
					return ctx.Err()
				}
				if !errors.Is(err, errPeerDeletedIKE) {
					t.failStatus("tunnel_network", "ePDG DPD liveness probe timed out (dead tunnel)")
				}
				t.cleanupAttempt(true)
				return fmt.Errorf("DPD liveness failed: %w", err)
			}
			t.logger.Debug("ePDG DPD liveness probe succeeded",
				slog.Int64("rtt_ms", time.Since(dpdStart).Milliseconds()),
				slog.Uint64("msg_id", uint64(msgID)),
			)

		case <-rekeyTicker.C:
			if err := t.rekeyChildSA(ctx); err != nil {
				if isFatalTunnelErr(err) {
					if t.isStopped() {
						return ctx.Err()
					}
					if ctx.Err() != nil {
						t.Close()
						return ctx.Err()
					}
					return err
				}
				t.logger.Warn("proactive ESP Child SA rekey failed — will recover on next cycle or DPD", slog.String("err", err.Error()))
			}
		}
	}
}

// rekeyChildSA performs a proactive zero-downtime ESP Child SA rekey (CREATE_CHILD_SA with REKEY_SA + optional PFS MODP-2048)
// per 3GPP TS 24.302 §7.2.2C, followed by an INFORMATIONAL DELETE of the retired ESP SPI.
func (t *Tunnel) rekeyChildSA(ctx context.Context) error {
	oldIn := t.childIn.Load()
	if oldIn == nil {
		return nil
	}
	var oldSPIBytes [4]byte
	binary.BigEndian.PutUint32(oldSPIBytes[:], oldIn.SPI)

	var newSPIiBytes [4]byte
	_, _ = rand.Read(newSPIiBytes[:])
	newSPIi := binary.BigEndian.Uint32(newSPIiBytes[:])

	ni := make([]byte, 32)
	_, _ = rand.Read(ni)

	// Offer both PFS (MODP_2048) and non-PFS ESP proposals so carriers like Telus & O2 both succeed
	dhKP, err := ikev2.GenerateDH(ikev2.DH_MODP_2048)
	if err != nil {
		return err
	}
	pfsProps := defaultESPProposalsWithPFS(newSPIiBytes[:], ikev2.DH_MODP_2048)

	t.mu.RLock()
	cpMode := t.cpModeUsed
	t.mu.RUnlock()
	if cpMode == "" {
		cpMode = "v6"
	}

	payloads := []ikev2.RawPayload{
		ikev2.BuildNotifyPayload(ikev2.ProtoESP, oldSPIBytes[:], ikev2.NotifyRekeySA, nil),
		ikev2.BuildSAPayload(pfsProps),
		{Type: ikev2.PayloadNonce, Body: ni},
		ikev2.BuildKEPayload(ikev2.DH_MODP_2048, dhKP.Pub),
		ikev2.BuildWildcardTS(ikev2.PayloadTSi, cpMode),
		ikev2.BuildWildcardTS(ikev2.PayloadTSr, cpMode),
	}

	msgID := t.nextMsgID()
	_, respPl, err := t.exchangeIKEEncrypted(ctx, ikev2.ExchCreateChildSA, msgID, payloads, 1200)
	if err != nil {
		return err
	}

	var childProps []ikev2.Proposal
	var nr, peerKE []byte
	for _, p := range respPl {
		switch p.Type {
		case ikev2.PayloadSA:
			childProps, _ = ikev2.ParseSAPayload(p.Body)
		case ikev2.PayloadNonce:
			nr = p.Body
		case ikev2.PayloadKE:
			if len(p.Body) > 4 {
				peerKE = p.Body[4:]
			}
		case ikev2.PayloadNotify:
			_, nt, _, _, ok := ikev2.ParseNotifyPayload(p.Body)
			if ok && nt < 16384 {
				return fmt.Errorf("ePDG rejected ESP rekey with Notify %d", nt)
			}
		}
	}
	if len(childProps) == 0 || len(childProps[0].SPI) != 4 || len(nr) == 0 {
		return fmt.Errorf("incomplete CREATE_CHILD_SA rekey response")
	}

	var pfsShared []byte
	if len(peerKE) > 0 {
		pfsShared, err = dhKP.ComputeShared(peerKE)
		if err != nil {
			return err
		}
	}

	newSPIr := binary.BigEndian.Uint32(childProps[0].SPI)
	encrID, encrBytes, integID, integBytes, err := extractESPTransformSizes(childProps[0])
	if err != nil {
		return err
	}
	cs, _, spiR := t.ikeSession()
	if cs == nil || spiR == 0 {
		return errIKESessionClosed
	}
	encrI, integI, encrR, integR := cs.DeriveChildSAKeys(ni, nr, pfsShared, encrBytes, integBytes)

	newOut := &esp.ChildSA{SPI: newSPIr, EncrID: encrID, IntegID: integID, EncrKey: encrI, IntegKey: integI}
	newIn := &esp.ChildSA{SPI: newSPIi, EncrID: encrID, IntegID: integID, EncrKey: encrR, IntegKey: integR}

	// Atomically promote new SAs while retaining oldIn in childInPrev for in-flight packets!
	t.childInPrev.Store(oldIn)
	t.childIn.Store(newIn)
	t.childOut.Store(newOut)

	// Send INFORMATIONAL DELETE for old ESP SPI
	delMsgID := t.nextMsgID()
	del := ikev2.BuildDeletePayload(ikev2.ProtoESP, [][]byte{oldSPIBytes[:]})
	if _, _, delErr := t.exchangeIKEEncrypted(ctx, ikev2.ExchInformational, delMsgID, []ikev2.RawPayload{del}, 0); delErr != nil {
		if isFatalTunnelErr(delErr) {
			return delErr
		}
		t.logger.Warn("old ESP Child SA DELETE timed out after rekey — continuing with new SPIs",
			slog.String("new_spi_in", fmt.Sprintf("0x%08x", newSPIi)),
			slog.String("new_spi_out", fmt.Sprintf("0x%08x", newSPIr)),
			slog.String("err", delErr.Error()),
		)
		return nil
	}

	t.logger.Info("proactive ESP Child SA rekey completed seamlessly",
		slog.String("new_spi_in", fmt.Sprintf("0x%08x", newSPIi)),
		slog.String("new_spi_out", fmt.Sprintf("0x%08x", newSPIr)),
	)
	return nil
}

func (t *Tunnel) handleInboundInformational(pkt []byte) error {
	cs, spiI, spiR := t.ikeSession()
	if cs == nil || spiR == 0 {
		return errIKESessionClosed
	}
	hdr, payloads, err := cs.DecryptMessage(pkt, true)
	if err != nil {
		t.logger.Warn("failed to decrypt inbound IKE message from ePDG",
			slog.Int("len", len(pkt)),
			slog.String("err", err.Error()),
		)
		return nil
	}
	if (hdr.Flags & ikev2.FlagResponse) != 0 {
		return nil
	}
	t.logger.Debug("received inbound IKE request from ePDG",
		slog.Int("exchange", int(hdr.Exchange)),
		slog.Uint64("msg_id", uint64(hdr.MessageID)),
		slog.Int("payload_count", len(payloads)),
	)

	switch hdr.Exchange {
	case ikev2.ExchInformational:
		peerDeletedIKE := false
		for _, p := range payloads {
			if p.Type == ikev2.PayloadDelete && len(p.Body) >= 4 && p.Body[0] == ikev2.ProtoIKE {
				peerDeletedIKE = true
			}
		}
		// Acknowledge responder's DPD or DELETE with empty INFORMATIONAL response
		respPkts, err := cs.BuildEncryptedMessage(spiI, spiR, ikev2.ExchInformational, ikev2.FlagInitiator|ikev2.FlagResponse, hdr.MessageID, nil, true, 0)
		if err == nil {
			t.sendIKEPackets(respPkts)
		}
		if peerDeletedIKE {
			t.failStatus("tunnel_network", "carrier ePDG closed IKE SA (DELETE received)")
			t.cleanupAttempt(false)
			return errPeerDeletedIKE
		}

	case ikev2.ExchCreateChildSA:
		// Refuse additional bearers / responder rekeys cleanly with NO_ADDITIONAL_SAS so ePDG stays happy
		n := ikev2.BuildNotifyPayload(0, nil, ikev2.NotifyNoAdditionalSAs, nil)
		respPkts, err := cs.BuildEncryptedMessage(spiI, spiR, ikev2.ExchCreateChildSA, ikev2.FlagInitiator|ikev2.FlagResponse, hdr.MessageID, []ikev2.RawPayload{n}, true, 0)
		if err == nil {
			t.sendIKEPackets(respPkts)
		}
	}
	return nil
}

// Close gracefully sends an IKEv2 INFORMATIONAL DELETE to the carrier ePDG (preventing zombie SAs!)
// and tears down the VirtualNIC and UDP socket.
func (t *Tunnel) Close() error {
	t.stopOnce.Do(func() {
		close(t.stopCh)
		t.cleanupAttempt(true)
		t.updateStatus(func(s *StatusSnapshot) {
			s.State = StateDown
		})
	})
	return nil
}

// cleanupAttempt optionally sends an IKEv2 DELETE if an IKE SA was already negotiated (critical when
// walking the CP auto-discovery ladder so the carrier ePDG immediately releases the old PDN session!)
// and closes the VirtualNIC & UDP socket.
func (t *Tunnel) cleanupAttempt(sendDelete bool) {
	t.mu.Lock()
	cs := t.crypto
	spiI := t.spiI
	spiR := t.spiR
	vnic := t.vnic
	conn := t.udpConn
	rem := t.remoteAddr
	natt := t.useNATT
	var delMsgID uint32
	shouldSendDelete := sendDelete && cs != nil && spiR != 0 && conn != nil && rem != nil
	if shouldSendDelete {
		t.msgID++
		delMsgID = t.msgID
	}
	t.spiR = 0
	t.crypto = nil
	t.vnic = nil
	t.udpConn = nil
	t.mu.Unlock()

	if shouldSendDelete {
		del := ikev2.BuildDeletePayload(ikev2.ProtoIKE, nil)
		if pkts, err := cs.BuildEncryptedMessage(spiI, spiR, ikev2.ExchInformational, ikev2.FlagInitiator, delMsgID, []ikev2.RawPayload{del}, true, 0); err == nil {
			writeIKEPackets(conn, rem, natt, pkts)
		}
	}
	t.childIn.Store(nil)
	t.childInPrev.Store(nil)
	t.childOut.Store(nil)

	if vnic != nil {
		_ = vnic.Close()
	}
	if conn != nil {
		_ = conn.Close()
	}
}

func (t *Tunnel) exchangeIKECleartext(ctx context.Context, reqPkt []byte, expectedMsgID uint32) ([]byte, error) {
	maxTries := 3
	if t.global.DPDMaxRetries > 0 && t.global.DPDMaxRetries < 5 {
		maxTries = t.global.DPDMaxRetries
	}
	timeout := 2 * time.Second

	for attempt := 0; attempt < maxTries; attempt++ {
		t.sendIKEPackets([][]byte{reqPkt})
		timer := time.NewTimer(timeout)
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return nil, ctx.Err()
			case <-t.stopCh:
				timer.Stop()
				return nil, fmt.Errorf("tunnel stopped")
			case rx := <-t.ikeRxCh:
				hdr, err := ikev2.ParseHeader(rx)
				if err != nil || hdr.MessageID != expectedMsgID || (hdr.Flags&ikev2.FlagResponse) == 0 {
					continue
				}
				timer.Stop()
				return rx, nil
			case <-timer.C:
				goto retryNext
			}
		}
	retryNext:
		timeout *= 2
	}
	return nil, fmt.Errorf("IKE request msg_id=%d timed out after %d attempts", expectedMsgID, maxTries)
}

func (t *Tunnel) exchangeIKEEncrypted(ctx context.Context, exch byte, msgID uint32, payloads []ikev2.RawPayload, maxFrag int) (ikev2.Header, []ikev2.RawPayload, error) {
	cs, spiI, spiR := t.ikeSession()
	if cs == nil || spiR == 0 {
		return ikev2.Header{}, nil, errIKESessionClosed
	}
	txPkts, err := cs.BuildEncryptedMessage(spiI, spiR, exch, ikev2.FlagInitiator, msgID, payloads, true, maxFrag)
	if err != nil {
		return ikev2.Header{}, nil, err
	}

	maxTries := 4
	timeout := 2500 * time.Millisecond
	var fc ikev2.FragmentCollector

	for attempt := 0; attempt < maxTries; attempt++ {
		if t.isStopped() {
			return ikev2.Header{}, nil, errIKESessionClosed
		}
		t.sendIKEPackets(txPkts)
		timer := time.NewTimer(timeout)
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return ikev2.Header{}, nil, ctx.Err()
			case <-t.stopCh:
				timer.Stop()
				return ikev2.Header{}, nil, errIKESessionClosed
			case rx := <-t.ikeRxCh:
				hdr, herr := ikev2.ParseHeader(rx)
				if herr != nil {
					continue
				}
				if (hdr.Flags & ikev2.FlagResponse) == 0 {
					// Concurrent ePDG request (e.g. DPD or DELETE) while waiting
					if ierr := t.handleInboundInformational(rx); ierr != nil {
						timer.Stop()
						return ikev2.Header{}, nil, ierr
					}
					continue
				}
				if hdr.MessageID != msgID {
					continue
				}
				if hdr.NextPayload == ikev2.PayloadSKF {
					fHdr, fPl, complete, ferr := cs.FeedSKF(&fc, rx, true)
					if ferr != nil {
						continue
					}
					if !complete {
						continue
					}
					timer.Stop()
					return fHdr, fPl, nil
				}
				dHdr, dPl, derr := cs.DecryptMessage(rx, true)
				if derr != nil {
					continue
				}
				timer.Stop()
				return dHdr, dPl, nil
			case <-timer.C:
				goto retryEnc
			}
		}
	retryEnc:
		timeout = min(timeout*2, 8*time.Second)
	}
	return ikev2.Header{}, nil, fmt.Errorf("IKE encrypted msg_id=%d timed out", msgID)
}

func (t *Tunnel) sendIKEPackets(pkts [][]byte) {
	t.mu.RLock()
	conn := t.udpConn
	rem := t.remoteAddr
	natt := t.useNATT
	t.mu.RUnlock()
	writeIKEPackets(conn, rem, natt, pkts)
}

func writeIKEPackets(conn net.PacketConn, rem *net.UDPAddr, natt bool, pkts [][]byte) {
	if conn == nil || rem == nil {
		return
	}
	for _, p := range pkts {
		out := p
		if natt {
			// Prepend 4-byte Non-ESP Zero Marker on UDP 4500
			out = make([]byte, 4+len(p))
			copy(out[4:], p)
		}
		_, _ = conn.WriteTo(out, rem)
	}
}

func (t *Tunnel) failStatus(code, text string) {
	t.logger.Warn("ePDG tunnel failure", slog.String("reason_code", code), slog.String("reason", text))
	t.updateStatus(func(s *StatusSnapshot) {
		s.State = StateDown
		s.ReasonCode = code
		s.ReasonText = text
	})
}

func parseCleartextMessage(raw []byte) (ikev2.Header, []ikev2.RawPayload, error) {
	hdr, err := ikev2.ParseHeader(raw)
	if err != nil {
		return hdr, nil, err
	}
	if int(hdr.Length) <= len(raw) {
		raw = raw[:hdr.Length]
	}
	pl, err := ikev2.DecodePayloads(hdr.NextPayload, raw[28:])
	return hdr, pl, err
}

func defaultIKEProposals() []ikev2.Proposal {
	return []ikev2.Proposal{
		{
			Num: 1, ProtocolID: ikev2.ProtoIKE,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 256},
				{Type: ikev2.TransTypePRF, ID: ikev2.PRF_HMAC_SHA2_256},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA2_256_128},
				{Type: ikev2.TransTypeDH, ID: ikev2.DH_MODP_2048},
			},
		},
		{
			Num: 2, ProtocolID: ikev2.ProtoIKE,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 128},
				{Type: ikev2.TransTypePRF, ID: ikev2.PRF_HMAC_SHA2_256},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA2_256_128},
				{Type: ikev2.TransTypeDH, ID: ikev2.DH_MODP_2048},
			},
		},
		{
			Num: 3, ProtocolID: ikev2.ProtoIKE,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 256},
				{Type: ikev2.TransTypePRF, ID: ikev2.PRF_HMAC_SHA1},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA1_96},
				{Type: ikev2.TransTypeDH, ID: ikev2.DH_MODP_2048},
			},
		},
		{
			Num: 4, ProtocolID: ikev2.ProtoIKE,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 128},
				{Type: ikev2.TransTypePRF, ID: ikev2.PRF_HMAC_SHA1},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA1_96},
				{Type: ikev2.TransTypeDH, ID: ikev2.DH_MODP_2048},
			},
		},
	}
}

func defaultESPProposals(spi4 []byte) []ikev2.Proposal {
	return []ikev2.Proposal{
		{
			Num: 1, ProtocolID: ikev2.ProtoESP, SPI: spi4,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 128},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA1_96},
				{Type: ikev2.TransTypeESN, ID: 0},
			},
		},
		{
			Num: 2, ProtocolID: ikev2.ProtoESP, SPI: spi4,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 256},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA2_256_128},
				{Type: ikev2.TransTypeESN, ID: 0},
			},
		},
		{
			Num: 3, ProtocolID: ikev2.ProtoESP, SPI: spi4,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 128},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA2_256_128},
				{Type: ikev2.TransTypeESN, ID: 0},
			},
		},
		{
			Num: 4, ProtocolID: ikev2.ProtoESP, SPI: spi4,
			Transforms: []ikev2.Transform{
				{Type: ikev2.TransTypeENCR, ID: ikev2.ENCR_AES_CBC, KeyLen: 256},
				{Type: ikev2.TransTypeINTEG, ID: ikev2.AUTH_HMAC_SHA1_96},
				{Type: ikev2.TransTypeESN, ID: 0},
			},
		},
	}
}

func defaultESPProposalsWithPFS(spi4 []byte, dhGroup uint16) []ikev2.Proposal {
	base := defaultESPProposals(spi4)
	out := make([]ikev2.Proposal, len(base))
	for i, p := range base {
		trs := make([]ikev2.Transform, 0, len(p.Transforms)+1)
		trs = append(trs, p.Transforms...)
		trs = append(trs, ikev2.Transform{Type: ikev2.TransTypeDH, ID: dhGroup})
		p.Transforms = trs
		out[i] = p
	}
	return out
}

func buildCryptoFromProposal(p ikev2.Proposal) (*ikev2.CryptoSuite, error) {
	cs := &ikev2.CryptoSuite{}
	for _, tr := range p.Transforms {
		switch tr.Type {
		case ikev2.TransTypeENCR:
			cs.EncrID = tr.ID
			cs.EncrKeyLen = int(tr.KeyLen / 8)
			if cs.EncrKeyLen == 0 {
				cs.EncrKeyLen = 16
			}
		case ikev2.TransTypePRF:
			cs.PRFID = tr.ID
		case ikev2.TransTypeINTEG:
			cs.IntegID = tr.ID
		}
	}
	if cs.EncrID != ikev2.ENCR_AES_CBC || (cs.PRFID != ikev2.PRF_HMAC_SHA2_256 && cs.PRFID != ikev2.PRF_HMAC_SHA1) {
		return nil, fmt.Errorf("unsupported negotiated IKE transforms encr=%d prf=%d", cs.EncrID, cs.PRFID)
	}
	return cs, nil
}

func extractESPTransformSizes(p ikev2.Proposal) (encrID uint16, encrBytes int, integID uint16, integBytes int, err error) {
	for _, tr := range p.Transforms {
		switch tr.Type {
		case ikev2.TransTypeENCR:
			encrID = tr.ID
			encrBytes = int(tr.KeyLen / 8)
			if encrBytes == 0 {
				encrBytes = 16
			}
		case ikev2.TransTypeINTEG:
			integID = tr.ID
			if tr.ID == ikev2.AUTH_HMAC_SHA2_256_128 {
				integBytes = 32
			} else {
				integBytes = 20
			}
		}
	}
	if encrID != ikev2.ENCR_AES_CBC || integBytes == 0 {
		return 0, 0, 0, 0, fmt.Errorf("unsupported ESP transform encr=%d integ=%d", encrID, integID)
	}
	return encrID, encrBytes, integID, integBytes, nil
}

func discoverOutboundAddrPort(dest netip.Addr, localPort uint16) netip.AddrPort {
	c, err := net.Dial("udp", net.JoinHostPort(dest.String(), "500"))
	if err == nil {
		defer c.Close()
		if ua, ok := c.LocalAddr().(*net.UDPAddr); ok {
			if ip, ok2 := netip.AddrFromSlice(ua.IP); ok2 {
				return netip.AddrPortFrom(ip.Unmap(), localPort)
			}
		}
	}
	return netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), localPort)
}

func sAddr(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.String()
}

func formatAddrs(list []netip.Addr) []string {
	out := make([]string, 0, len(list))
	for _, a := range list {
		out = append(out, a.String())
	}
	return out
}
