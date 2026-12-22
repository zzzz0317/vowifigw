package ua

import (
	"bufio"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/netstack"
	"github.com/zzzz0317/vowifigw/internal/hal"
	"github.com/zzzz0317/vowifigw/internal/ims/secagree"
)

var msisdnURIRe = regexp.MustCompile(`(?i)<(?:tel|sip):(\+?[0-9]{7,16})`)

// Client manages the per-SIM 3GPP IMS SIP registration (over userspace sec-agree IPsec),
// persistent TCP/UDP transport to the P-CSCF, outbound SIP requests (SMS MESSAGE, voice INVITE),
// and inbound request dispatching (MT SMS, MT Call INVITE, BYE, CANCEL).
type Client struct {
	line      config.LineConfig
	userAgent string
	vnic      *netstack.VirtualNIC
	auth      hal.Authenticator
	logger    *slog.Logger

	onRegistered func(msisdn string)
	onRefreshErr func(reason string)
	onRequest    func(req *Message, replyFn func(resp *Message) error)

	minRefresh   time.Duration
	recoveryWait time.Duration

	mu              sync.RWMutex
	localIP         netip.Addr
	pcscfIP         netip.Addr
	pcscfCandidates []netip.Addr
	pcscfIdx        int
	basePort        uint16
	secCli          secagree.ClientParams
	secSrv          secagree.ServerParams
	secEng          *secagree.Engine
	hasSecAgree     bool
	serviceRoutes   []string
	associatedURI   string
	msisdn          string
	contactUser     string
	regCallID       string
	lastChallenge   AKAChallenge
	lastRES         []byte
	hasLastAuth     bool
	authNC          uint32
	grantedExpires  int
	regExpiresAt    time.Time
	regCSeq         atomic.Uint32
	outCSeq         atomic.Uint32

	protConn   net.Conn
	protWriteM sync.Mutex
	serverLn   net.Listener
	pendingTx  map[string]chan *Message // key = CallID + "|" + CSeqMethod

	closed     bool
	stopCh     chan struct{}
	connLostCh chan struct{}
}

type sipStatusError struct {
	StatusCode int
	Reason     string
	RetryAfter int
}

func (e *sipStatusError) Error() string {
	return fmt.Sprintf("re-REGISTER returned %d %s", e.StatusCode, e.Reason)
}

type Options struct {
	Line               config.LineConfig
	UserAgent          string
	VNIC               *netstack.VirtualNIC
	PCSCFs             []string
	Auth               hal.Authenticator
	Logger             *slog.Logger
	BasePort           uint16
	OnRegistered       func(msisdn string)
	OnRefreshError     func(reason string)
	OnRequest          func(req *Message, replyFn func(resp *Message) error)
	MinRefreshInterval time.Duration
	RecoveryBackoff    time.Duration
}

func NewClient(opts Options) (*Client, error) {
	if opts.VNIC == nil {
		return nil, fmt.Errorf("ims.ua: VirtualNIC is nil")
	}
	if len(opts.PCSCFs) == 0 {
		return nil, fmt.Errorf("ims.ua: no P-CSCF address available")
	}
	var candidates []netip.Addr
	for _, s := range opts.PCSCFs {
		ip, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil {
			continue
		}
		if ip.Is6() && opts.VNIC.IPv6().IsValid() {
			if len(candidates) == 0 || candidates[0].Is6() {
				candidates = append(candidates, ip)
			}
			continue
		}
		if ip.Is4() && opts.VNIC.IPv4().IsValid() {
			if len(candidates) == 0 || candidates[0].Is4() {
				candidates = append(candidates, ip)
			}
		}
	}
	if len(candidates) == 0 {
		return nil, fmt.Errorf("ims.ua: no P-CSCF matches VirtualNIC address family")
	}
	chosenPCSCF := candidates[0]

	var localIP netip.Addr
	if chosenPCSCF.Is6() {
		localIP = opts.VNIC.IPv6()
	} else {
		localIP = opts.VNIC.IPv4()
	}

	basePort := opts.BasePort
	if basePort < 10000 {
		basePort = 41000
	}
	minRefresh := opts.MinRefreshInterval
	if minRefresh <= 0 {
		minRefresh = 30 * time.Second
	}
	recoveryWait := opts.RecoveryBackoff
	if recoveryWait <= 0 {
		recoveryWait = 5 * time.Second
	}

	uaStr := config.ResolveUserAgent(opts.UserAgent, opts.Line.UserAgent)
	lg := opts.Logger
	if lg == nil {
		lg = slog.Default()
	}

	c := &Client{
		line:            opts.Line,
		userAgent:       uaStr,
		vnic:            opts.VNIC,
		auth:            opts.Auth,
		logger:          lg,
		onRegistered:    opts.OnRegistered,
		onRefreshErr:    opts.OnRefreshError,
		onRequest:       opts.OnRequest,
		minRefresh:      minRefresh,
		recoveryWait:    recoveryWait,
		localIP:         localIP,
		pcscfIP:         chosenPCSCF,
		pcscfCandidates: candidates,
		basePort:        basePort,
		secCli:          secagree.GenerateClientParams(basePort),
		contactUser:     opts.Line.IMSI,
		regCallID:       RandomHex(12) + "@" + formatSIPHost(localIP),
		grantedExpires:  600,
		pendingTx:       make(map[string]chan *Message),
		stopCh:          make(chan struct{}),
		connLostCh:      make(chan struct{}, 1),
	}
	c.outCSeq.Store(100)
	c.logger.Debug("IMS UA client initialized",
		slog.String("local_ip", localIP.String()),
		slog.String("pcscf_ip", chosenPCSCF.String()),
		slog.String("candidate_pcscfs", strings.Join(opts.PCSCFs, ", ")),
		slog.String("user_agent", uaStr),
		slog.Int("ue_port_c", int(c.secCli.PortC)),
		slog.Int("ue_port_s", int(c.secCli.PortS)),
		slog.Uint64("ue_spi_c", uint64(c.secCli.SPIC)),
		slog.Uint64("ue_spi_s", uint64(c.secCli.SPIS)),
		slog.String("reg_call_id", c.regCallID),
	)
	return c, nil
}

func (c *Client) isClosed() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.closed
}

func (c *Client) secStatsAttrs() []any {
	c.mu.RLock()
	eng := c.secEng
	c.mu.RUnlock()
	if eng == nil {
		return nil
	}
	txC, txS, rxOK, rxDrop := eng.Stats()
	return []any{
		slog.Uint64("esp_tx_c", txC),
		slog.Uint64("esp_tx_s", txS),
		slog.Uint64("esp_rx_ok", rxOK),
		slog.Uint64("esp_rx_drop", rxDrop),
	}
}

func connAddr(a net.Addr) string {
	if a == nil {
		return "<nil>"
	}
	return a.String()
}

func (c *Client) LocalIP() netip.Addr { return c.localIP }
func (c *Client) PCSCFIP() netip.Addr {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.pcscfIP
}

func (c *Client) MSISDN() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.msisdn != "" {
		return c.msisdn
	}
	return c.line.MSISDN
}

func (c *Client) AssociatedURI() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.associatedURI != "" {
		return c.associatedURI
	}
	realm := c.line.IMSRealm()
	if c.line.MSISDN != "" {
		return fmt.Sprintf("<sip:%s@%s>", c.line.MSISDN, realm)
	}
	return fmt.Sprintf("<sip:%s@%s>", c.line.IMSI, realm)
}

func (c *Client) ServiceRoutes() []string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return append([]string(nil), c.serviceRoutes...)
}

func (c *Client) nextRefreshDuration() time.Duration {
	c.mu.RLock()
	exp := c.grantedExpires
	c.mu.RUnlock()
	if exp <= 0 {
		exp = 600
	}
	var d time.Duration
	if exp > 1200 {
		d = time.Duration(exp-600) * time.Second
	} else {
		d = time.Duration(exp/2) * time.Second
	}
	if d < c.minRefresh {
		d = c.minRefresh
	}
	return d
}

func (c *Client) expiresAt() time.Time {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.regExpiresAt
}

func (c *Client) drainConnLost() {
	select {
	case <-c.connLostCh:
	default:
	}
}

func (c *Client) resetTransport(rotatePCSCF bool) {
	c.mu.Lock()
	oldLn := c.serverLn
	oldConn := c.protConn
	c.serverLn = nil
	c.protConn = nil
	c.secEng = nil
	c.hasSecAgree = false
	c.secSrv = secagree.ServerParams{}
	c.hasLastAuth = false
	c.lastRES = nil
	c.authNC = 0
	c.basePort += 10
	if c.basePort > 49000 || c.basePort < 10000 {
		c.basePort = 41000
	}
	if rotatePCSCF && len(c.pcscfCandidates) > 1 {
		c.pcscfIdx = (c.pcscfIdx + 1) % len(c.pcscfCandidates)
		c.pcscfIP = c.pcscfCandidates[c.pcscfIdx]
	}
	c.secCli = secagree.GenerateClientParams(c.basePort)
	c.regCallID = RandomHex(12) + "@" + formatSIPHost(c.localIP)
	newPCSCF := c.pcscfIP
	newPortC := c.secCli.PortC
	newPortS := c.secCli.PortS
	c.mu.Unlock()

	if oldLn != nil {
		_ = oldLn.Close()
	}
	if oldConn != nil {
		_ = oldConn.Close()
	}
	c.vnic.SetFilters(nil, nil)
	c.drainConnLost()
	c.logger.Debug("reset IMS transport for fresh registration",
		slog.String("pcscf_ip", newPCSCF.String()),
		slog.Int("ue_port_c", int(newPortC)),
		slog.Int("ue_port_s", int(newPortS)),
		slog.Bool("rotated_pcscf", rotatePCSCF),
	)
}

func (c *Client) recoverRegistration(ctx context.Context, reason string) error {
	if c.onRefreshErr != nil {
		c.onRefreshErr(reason)
	}
	maxRounds := max(3, len(c.pcscfCandidates)*2)
	backoff := c.recoveryWait
	var lastErr error
	for round := 0; round < maxRounds; round++ {
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-c.stopCh:
			timer.Stop()
			return fmt.Errorf("ims client closed")
		case <-timer.C:
		}
		c.resetTransport(round > 0)
		if rerr := c.registerFlow(ctx, 600); rerr == nil {
			c.drainConnLost()
			c.logger.Info("IMS registration automatically recovered in-tunnel",
				slog.Int("round", round+1),
				slog.String("pcscf_ip", c.PCSCFIP().String()),
			)
			return nil
		} else {
			lastErr = rerr
			c.logger.Warn("IMS in-tunnel recovery attempt failed",
				slog.Int("round", round+1),
				slog.Int("max_rounds", maxRounds),
				slog.String("err", rerr.Error()),
			)
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
	return fmt.Errorf("ims recovery exhausted after %d rounds: %w", maxRounds, lastErr)
}

// RegisterAndServe performs initial 3GPP IMS REGISTER (with sec-agree + IMS-AKA + AUTS resync if needed),
// then maintains periodic re-registration (supporting 401 Make-Before-Break rekey, 503 Retry-After, and auto-recovery)
// and CRLF TCP keepalives until ctx is cancelled.
func (c *Client) RegisterAndServe(ctx context.Context) error {
	c.logger.Debug("starting IMS initial registration",
		slog.Int("requested_expires", 600),
		slog.String("pcscf_ip", c.PCSCFIP().String()),
		slog.String("local_ip", c.localIP.String()),
	)
	if err := c.registerFlow(ctx, 600); err != nil {
		return err
	}

	nextRef := c.nextRefreshDuration()
	reRegTimer := time.NewTimer(nextRef)
	kaTicker := time.NewTicker(25 * time.Second)
	defer reRegTimer.Stop()
	defer kaTicker.Stop()

	c.logger.Debug("entering IMS registration maintenance loop",
		slog.Duration("re_reg_interval", nextRef),
		slog.String("keepalive_interval", "25s"),
	)

	for {
		select {
		case <-ctx.Done():
			c.logger.Debug("IMS RegisterAndServe exited due to context cancellation", slog.String("err", ctx.Err().Error()))
			c.Close()
			return ctx.Err()
		case <-c.stopCh:
			c.logger.Debug("IMS RegisterAndServe exited due to stop signal")
			return nil
		case <-kaTicker.C:
			c.sendCRLFKeepalive()
		case <-c.connLostCh:
			c.logger.Warn("protected IMS TCP connection lost — initiating automatic re-registration")
			if !reRegTimer.Stop() {
				select {
				case <-reRegTimer.C:
				default:
				}
			}
			if rerr := c.recoverRegistration(ctx, "protected P-CSCF TCP connection closed"); rerr != nil {
				return rerr
			}
			reRegTimer.Reset(c.nextRefreshDuration())
		case <-reRegTimer.C:
			err := c.refreshRegistration(ctx, 600)
			if err == nil {
				reRegTimer.Reset(c.nextRefreshDuration())
				continue
			}
			args := append([]any{slog.String("err", err.Error())}, c.secStatsAttrs()...)
			c.logger.Warn("IMS periodic re-registration failed", args...)

			var se *sipStatusError
			if errors.As(err, &se) && se.StatusCode == 503 && se.RetryAfter > 0 {
				retryDur := time.Duration(se.RetryAfter) * time.Second
				rem := time.Until(c.expiresAt())
				if retryDur+30*time.Second < rem {
					c.logger.Info("respecting P-CSCF 503 Retry-After before registration expiry",
						slog.Duration("retry_after", retryDur),
						slog.Duration("remaining_expiry", rem),
					)
					reRegTimer.Reset(retryDur)
					continue
				}
			}

			if rerr := c.recoverRegistration(ctx, err.Error()); rerr != nil {
				return rerr
			}
			reRegTimer.Reset(c.nextRefreshDuration())
		}
	}
}

func (c *Client) registerFlow(ctx context.Context, expiresSec int) error {
	c.mu.RLock()
	pcscfIP := c.pcscfIP
	secCli := c.secCli
	c.mu.RUnlock()

	// 1. Open unprotected TCP connection to P-CSCF:5060 for initial REGISTER
	pcscf5060 := netip.AddrPortFrom(pcscfIP, 5060)
	c.logger.Debug("dialing unprotected P-CSCF TCP 5060", slog.String("remote", pcscf5060.String()))
	dCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	unprotConn, err := c.vnic.DialTCP(dCtx, 0, pcscf5060)
	cancel()
	if err != nil {
		return fmt.Errorf("ims: dial P-CSCF %s TCP 5060 failed: %w", pcscf5060, err)
	}
	defer unprotConn.Close()
	c.logger.Debug("connected unprotected P-CSCF TCP 5060",
		slog.String("local", connAddr(unprotConn.LocalAddr())),
		slog.String("remote", connAddr(unprotConn.RemoteAddr())),
	)

	// Listen on our protected server port (PortS) BEFORE installing sec-agree so P-CSCF inbound connections succeed immediately!
	srvLn, err := c.vnic.ListenTCP(secCli.PortS, c.localIP.Is6())
	if err != nil {
		return fmt.Errorf("ims: listen protected port_s %d: %w", secCli.PortS, err)
	}
	c.logger.Debug("listening on protected UE port_s", slog.Int("ue_port_s", int(secCli.PortS)))
	c.mu.Lock()
	c.serverLn = srvLn
	c.mu.Unlock()
	go c.acceptInboundLoop(srvLn)

	fromTag := RandomHex(6)
	reg1 := c.buildRegisterMessage(fromTag, expiresSec, 5060, secCli.PortS, secCli, false, "", "")
	reg1Raw := reg1.Bytes()
	c.logger.Debug("IMS SIP TX (unprotected)",
		slog.String("summary", reg1.Summary()),
		slog.String("call_id", reg1.CallID()),
		slog.String("cseq", reg1.Header("CSeq")),
		slog.String("local", connAddr(unprotConn.LocalAddr())),
		slog.String("remote", connAddr(unprotConn.RemoteAddr())),
		slog.Int("bytes", len(reg1Raw)),
		slog.String("sip", reg1.DebugString()),
	)

	_ = unprotConn.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := unprotConn.Write(reg1Raw); err != nil {
		return fmt.Errorf("ims: write REGISTER #1: %w", err)
	}

	reader := bufio.NewReader(unprotConn)
	var resp401 *Message
	for {
		msg, rerr := ReadSIPMessageFromStream(reader)
		if rerr != nil {
			return fmt.Errorf("ims: read REGISTER #1 response: %w", rerr)
		}
		c.logger.Debug("IMS SIP RX (unprotected)",
			slog.String("summary", msg.Summary()),
			slog.Int("status", msg.StatusCode),
			slog.String("reason", msg.Reason),
			slog.String("call_id", msg.CallID()),
			slog.String("cseq", msg.Header("CSeq")),
			slog.String("remote", connAddr(unprotConn.RemoteAddr())),
			slog.String("sip", msg.DebugString()),
		)
		if msg.IsResponse && msg.StatusCode >= 100 && msg.StatusCode < 200 {
			continue // 100 Trying
		}
		resp401 = msg
		break
	}

	c.logger.Info("received REGISTER #1 response from P-CSCF",
		slog.Int("status", resp401.StatusCode),
		slog.String("security_server", strings.Join(resp401.HeaderValues("Security-Server"), ", ")),
		slog.String("www_auth", resp401.Header("WWW-Authenticate")),
	)
	if resp401.StatusCode == 200 {
		// Carrier accepted without 401 challenge (rare)
		c.learnRegistration200(resp401)
		return nil
	}
	if resp401.StatusCode != 401 {
		return fmt.Errorf("ims: unexpected REGISTER #1 status %d %s", resp401.StatusCode, resp401.Reason)
	}

	// Up to 2 challenge rounds (in case first round returns USIM SQN AUTS resync -> second 401 succeeds!)
	for round := 1; round <= 2; round++ {
		wwwAuth := resp401.Header("WWW-Authenticate")
		if wwwAuth == "" {
			return fmt.Errorf("ims: 401 response missing WWW-Authenticate header")
		}
		chl, cerr := ParseWWWAuthenticate(wwwAuth)
		if cerr != nil {
			return cerr
		}
		c.logger.Debug("parsed IMS-AKA WWW-Authenticate challenge",
			slog.Int("round", round),
			slog.String("realm", chl.Realm),
			slog.String("algorithm", chl.Algorithm),
			slog.String("qop", chl.Qop),
			slog.String("opaque", chl.Opaque),
			slog.String("rand_hex", strings.ToUpper(hex.EncodeToString(chl.RAND))),
			slog.String("autn_hex", strings.ToUpper(hex.EncodeToString(chl.AUTN))),
		)
		realm := c.line.IMSRealm()
		username := c.line.IMSI + "@" + realm
		reqURI := "sip:" + realm

		var akaRes *hal.AKAResult
		var auts []byte
		if len(chl.RAND) == 16 && len(chl.AUTN) == 16 {
			res, aerr := c.auth.AuthenticateAKA(ctx, chl.RAND, chl.AUTN)
			if aerr != nil {
				if errors.Is(aerr, hal.ErrAuthSyncFailure) && res != nil && len(res.AUTS) == 14 {
					c.logger.Warn("IMS-AKA USIM SQN out of sync — sending AUTS resynchronization REGISTER",
						slog.String("auts_hex", strings.ToUpper(hex.EncodeToString(res.AUTS))),
					)
					auts = res.AUTS
				} else {
					return fmt.Errorf("ims: USIM IMS-AKA failed: %w", aerr)
				}
			} else {
				akaRes = res
				c.logger.Debug("USIM IMS-AKA succeeded",
					slog.Int("round", round),
					slog.Int("res_len", len(akaRes.RES)),
				)
			}
		}

		if len(auts) == 14 {
			// Send resync REGISTER over unprotected 5060 with empty password + auts= base64
			authHdr := BuildDigestAuthorization(username, chl.Realm, "REGISTER", reqURI, nil, chl, uint32(round), auts)
			resyncReg := c.buildRegisterMessage(fromTag, expiresSec, 5060, secCli.PortS, secCli, false, authHdr, "")
			resyncRaw := resyncReg.Bytes()
			c.logger.Debug("IMS SIP TX (unprotected)",
				slog.String("summary", resyncReg.Summary()),
				slog.String("call_id", resyncReg.CallID()),
				slog.String("cseq", resyncReg.Header("CSeq")),
				slog.String("local", connAddr(unprotConn.LocalAddr())),
				slog.String("remote", connAddr(unprotConn.RemoteAddr())),
				slog.Int("bytes", len(resyncRaw)),
				slog.String("sip", resyncReg.DebugString()),
			)
			_ = unprotConn.SetDeadline(time.Now().Add(10 * time.Second))
			if _, werr := unprotConn.Write(resyncRaw); werr != nil {
				return fmt.Errorf("ims: write AUTS resync REGISTER: %w", werr)
			}
			for {
				msg, rerr := ReadSIPMessageFromStream(reader)
				if rerr != nil {
					return fmt.Errorf("ims: read resync 401: %w", rerr)
				}
				c.logger.Debug("IMS SIP RX (unprotected)",
					slog.String("summary", msg.Summary()),
					slog.Int("status", msg.StatusCode),
					slog.String("reason", msg.Reason),
					slog.String("call_id", msg.CallID()),
					slog.String("cseq", msg.Header("CSeq")),
					slog.String("remote", connAddr(unprotConn.RemoteAddr())),
					slog.String("sip", msg.DebugString()),
				)
				if msg.IsResponse && msg.StatusCode < 200 {
					continue
				}
				resp401 = msg
				break
			}
			if resp401.StatusCode != 401 {
				return fmt.Errorf("ims: expected fresh 401 after AUTS resync, got %d %s", resp401.StatusCode, resp401.Reason)
			}
			continue
		}

		// Check if P-CSCF negotiated RFC 3329 `Security-Server` IPsec!
		secSrvHdr := strings.Join(resp401.HeaderValues("Security-Server"), ", ")
		var secVerify string
		targetPort := uint16(5060)
		localBindPort := uint16(0)
		viaPort := uint16(5060)

		if secSrvHdr != "" && akaRes != nil {
			srvParams, serr := secagree.ParseSecurityServer(secSrvHdr)
			if serr != nil {
				return serr
			}
			eng, eerr := secagree.NewEngine(pcscfIP, secCli, srvParams, akaRes.CK, akaRes.IK)
			if eerr != nil {
				return eerr
			}
			eng.SetLogger(c.logger.With(slog.String("sub", "secagree")))
			// Install userspace Transport-Mode ESP filters onto this SIM's VirtualNIC!
			c.vnic.SetFilters(eng.OutboundFilter, eng.InboundFilter)

			c.mu.Lock()
			c.secSrv = srvParams
			c.secEng = eng
			c.hasSecAgree = true
			c.mu.Unlock()

			secVerify = srvParams.RawHeader
			targetPort = srvParams.PortS
			localBindPort = secCli.PortC
			viaPort = secCli.PortC

			c.logger.Info("installed userspace IMS SIP IPsec (sec-agree)",
				slog.String("alg", srvParams.Alg),
				slog.String("ealg", srvParams.EAlg),
				slog.Int("ue_port_c", int(secCli.PortC)),
				slog.Int("ue_port_s", int(secCli.PortS)),
				slog.Uint64("ue_spi_c", uint64(secCli.SPIC)),
				slog.Uint64("ue_spi_s", uint64(secCli.SPIS)),
				slog.Int("pcscf_port_c", int(srvParams.PortC)),
				slog.Int("pcscf_port_s", int(srvParams.PortS)),
				slog.Uint64("pcscf_spi_c", uint64(srvParams.SPIC)),
				slog.Uint64("pcscf_spi_s", uint64(srvParams.SPIS)),
			)
		}

		// Open persistent TCP connection (from UE PortC -> P-CSCF PortS if sec-agree is active!)
		targetAP := netip.AddrPortFrom(pcscfIP, targetPort)
		c.logger.Debug("dialing protected P-CSCF TCP",
			slog.Int("local_port", int(localBindPort)),
			slog.String("remote", targetAP.String()),
		)
		pCtx, pCancel := context.WithTimeout(ctx, 10*time.Second)
		protConn, derr := c.vnic.DialTCP(pCtx, localBindPort, targetAP)
		pCancel()
		if derr != nil {
			return fmt.Errorf("ims: dial protected P-CSCF port %d failed: %w", targetPort, derr)
		}
		c.logger.Debug("connected protected P-CSCF TCP",
			slog.String("local", connAddr(protConn.LocalAddr())),
			slog.String("remote", connAddr(protConn.RemoteAddr())),
		)

		c.mu.Lock()
		c.protConn = protConn
		hasSec := c.hasSecAgree
		c.mu.Unlock()
		go c.readStreamLoop(protConn, "outbound-port_c")

		var passBytes []byte
		if akaRes != nil {
			passBytes = akaRes.RES
		}
		authHdr := BuildDigestAuthorization(username, chl.Realm, "REGISTER", reqURI, passBytes, chl, 1, nil)
		reg2 := c.buildRegisterMessage(fromTag, expiresSec, viaPort, secCli.PortS, secCli, hasSec, authHdr, secVerify)

		resp200, txErr := c.SendRequestAndWait(ctx, reg2, 12*time.Second)
		if txErr != nil {
			return fmt.Errorf("ims: authenticated REGISTER #2 failed: %w", txErr)
		}
		if resp200.StatusCode != 200 {
			return fmt.Errorf("ims: carrier rejected IMS REGISTER #2 with %d %s", resp200.StatusCode, resp200.Reason)
		}

		c.mu.Lock()
		c.lastChallenge = chl
		c.lastRES = append([]byte(nil), passBytes...)
		c.hasLastAuth = len(passBytes) > 0
		c.authNC = 1
		c.mu.Unlock()

		c.learnRegistration200(resp200)
		return nil
	}

	return fmt.Errorf("ims: exhausted AKA authentication rounds")
}

func (c *Client) refreshRegistration(ctx context.Context, expiresSec int) error {
	c.mu.Lock()
	hasSec := c.hasSecAgree
	curSecCli := c.secCli
	secVerify := c.secSrv.RawHeader
	pcscfIP := c.pcscfIP
	basePort := c.basePort
	regCID := c.regCallID
	hasAuth := c.hasLastAuth
	lastChl := c.lastChallenge
	lastRES := append([]byte(nil), c.lastRES...)
	var nextNC uint32
	if hasAuth {
		c.authNC++
		nextNC = c.authNC
	}
	c.mu.Unlock()

	// Per 3GPP TS 33.203 §7.1 / TS 24.229 §5.1.1.4: advertise fresh SPIs & candidate PortC in Security-Client
	// so the P-CSCF never collides with the currently active SA!
	candSecCli := secagree.NextRekeyClientParams(curSecCli, basePort)

	realm := c.line.IMSRealm()
	username := c.line.IMSI + "@" + realm
	reqURI := "sip:" + realm
	cachedAuth := ""
	if hasAuth {
		cachedAuth = BuildDigestAuthorization(username, lastChl.Realm, "REGISTER", reqURI, lastRES, lastChl, nextNC, nil)
	}

	startArgs := append([]any{
		slog.Int("requested_expires", expiresSec),
		slog.String("call_id", regCID),
		slog.Bool("has_sec_agree", hasSec),
		slog.Bool("has_cached_auth", hasAuth),
		slog.Int("cand_port_c", int(candSecCli.PortC)),
		slog.Uint64("cand_spi_c", uint64(candSecCli.SPIC)),
		slog.Uint64("cand_spi_s", uint64(candSecCli.SPIS)),
	}, c.secStatsAttrs()...)
	c.logger.Debug("sending IMS periodic re-REGISTER", startArgs...)

	fromTag := RandomHex(6)
	viaPort := uint16(5060)
	if hasSec {
		viaPort = curSecCli.PortC
	}
	reg := c.buildRegisterMessage(fromTag, expiresSec, viaPort, curSecCli.PortS, candSecCli, hasSec, cachedAuth, secVerify)
	resp, err := c.SendRequestAndWait(ctx, reg, 10*time.Second)
	if err != nil {
		errArgs := append([]any{slog.String("err", err.Error())}, c.secStatsAttrs()...)
		c.logger.Warn("IMS re-REGISTER request failed", errArgs...)
		return err
	}
	if resp.StatusCode == 200 {
		c.learnRegistration200(resp)
		return nil
	}
	if resp.StatusCode == 401 {
		c.logger.Info("IMS re-REGISTER received 401 challenge — performing Make-Before-Break AKA re-authentication",
			slog.String("call_id", resp.CallID()),
			slog.String("cseq", resp.Header("CSeq")),
		)
		resp401 := resp
		var oldConn net.Conn
		defer func() {
			if oldConn != nil {
				_ = oldConn.Close()
			}
		}()

		for round := 1; round <= 2; round++ {
			wwwAuth := resp401.Header("WWW-Authenticate")
			if wwwAuth == "" {
				return fmt.Errorf("ims: re-REGISTER 401 missing WWW-Authenticate header")
			}
			chl, cerr := ParseWWWAuthenticate(wwwAuth)
			if cerr != nil {
				return cerr
			}
			var akaRes *hal.AKAResult
			var auts []byte
			if len(chl.RAND) == 16 && len(chl.AUTN) == 16 {
				res, aerr := c.auth.AuthenticateAKA(ctx, chl.RAND, chl.AUTN)
				if aerr != nil {
					if errors.Is(aerr, hal.ErrAuthSyncFailure) && res != nil && len(res.AUTS) == 14 {
						c.logger.Warn("IMS re-REGISTER AKA SQN out of sync — sending AUTS resync",
							slog.String("auts_hex", strings.ToUpper(hex.EncodeToString(res.AUTS))),
						)
						auts = res.AUTS
					} else {
						return fmt.Errorf("ims: re-REGISTER USIM IMS-AKA failed: %w", aerr)
					}
				} else {
					akaRes = res
				}
			}

			if len(auts) == 14 {
				authHdr := BuildDigestAuthorization(username, chl.Realm, "REGISTER", reqURI, nil, chl, uint32(round), auts)
				resyncReg := c.buildRegisterMessage(fromTag, expiresSec, viaPort, curSecCli.PortS, candSecCli, hasSec, authHdr, secVerify)
				rMsg, rerr := c.SendRequestAndWait(ctx, resyncReg, 10*time.Second)
				if rerr != nil {
					return fmt.Errorf("ims: re-REGISTER AUTS resync failed: %w", rerr)
				}
				if rMsg.StatusCode != 401 {
					return fmt.Errorf("ims: expected fresh 401 after re-REGISTER AUTS resync, got %d %s", rMsg.StatusCode, rMsg.Reason)
				}
				resp401 = rMsg
				continue
			}

			secSrvHdr := strings.Join(resp401.HeaderValues("Security-Server"), ", ")
			newSecVerify := secVerify
			activeSecCli := curSecCli
			activeHasSec := hasSec

			if secSrvHdr != "" && akaRes != nil {
				newSrvParams, serr := secagree.ParseSecurityServer(secSrvHdr)
				if serr != nil {
					return serr
				}
				c.mu.RLock()
				eng := c.secEng
				c.mu.RUnlock()
				if eng == nil {
					var eerr error
					eng, eerr = secagree.NewEngine(pcscfIP, candSecCli, newSrvParams, akaRes.CK, akaRes.IK)
					if eerr != nil {
						return eerr
					}
					eng.SetLogger(c.logger.With(slog.String("sub", "secagree")))
					c.vnic.SetFilters(eng.OutboundFilter, eng.InboundFilter)
				} else {
					if rerr := eng.Rekey(candSecCli, newSrvParams, akaRes.CK, akaRes.IK); rerr != nil {
						return rerr
					}
				}

				targetAP := netip.AddrPortFrom(pcscfIP, newSrvParams.PortS)
				pCtx, pCancel := context.WithTimeout(ctx, 10*time.Second)
				newProtConn, derr := c.vnic.DialTCP(pCtx, candSecCli.PortC, targetAP)
				pCancel()
				if derr != nil {
					return fmt.Errorf("ims: dial rekeyed P-CSCF port %d failed: %w", newSrvParams.PortS, derr)
				}

				c.mu.Lock()
				oldConn = c.protConn
				c.protConn = newProtConn
				c.secEng = eng
				c.secCli = candSecCli
				c.secSrv = newSrvParams
				c.hasSecAgree = true
				c.mu.Unlock()
				go c.readStreamLoop(newProtConn, "outbound-port_c")

				activeSecCli = candSecCli
				activeHasSec = true
				newSecVerify = newSrvParams.RawHeader
				c.logger.Info("Make-Before-Break IMS sec-agree SA rekeyed",
					slog.Int("new_ue_port_c", int(candSecCli.PortC)),
					slog.Uint64("new_ue_spi_c", uint64(candSecCli.SPIC)),
					slog.Uint64("new_ue_spi_s", uint64(candSecCli.SPIS)),
					slog.Int("pcscf_port_s", int(newSrvParams.PortS)),
					slog.Uint64("pcscf_spi_c", uint64(newSrvParams.SPIC)),
					slog.Uint64("pcscf_spi_s", uint64(newSrvParams.SPIS)),
				)
			}

			var passBytes []byte
			if akaRes != nil {
				passBytes = akaRes.RES
			}
			authHdr := BuildDigestAuthorization(username, chl.Realm, "REGISTER", reqURI, passBytes, chl, 1, nil)
			newViaPort := uint16(5060)
			if activeHasSec {
				newViaPort = activeSecCli.PortC
			}
			reg2 := c.buildRegisterMessage(fromTag, expiresSec, newViaPort, activeSecCli.PortS, activeSecCli, activeHasSec, authHdr, newSecVerify)
			resp200, txErr := c.SendRequestAndWait(ctx, reg2, 12*time.Second)
			if txErr != nil {
				return fmt.Errorf("ims: re-REGISTER #2 after 401 failed: %w", txErr)
			}
			if resp200.StatusCode != 200 {
				return &sipStatusError{
					StatusCode: resp200.StatusCode,
					Reason:     resp200.Reason,
					RetryAfter: ParseRetryAfter(resp200.Header("Retry-After")),
				}
			}

			c.mu.Lock()
			c.lastChallenge = chl
			c.lastRES = append([]byte(nil), passBytes...)
			c.hasLastAuth = len(passBytes) > 0
			c.authNC = 1
			c.mu.Unlock()

			c.learnRegistration200(resp200)
			return nil
		}
		return fmt.Errorf("ims: exhausted re-REGISTER AKA authentication rounds")
	}

	retryAfter := ParseRetryAfter(resp.Header("Retry-After"))
	rejArgs := append([]any{
		slog.Int("status", resp.StatusCode),
		slog.String("reason", resp.Reason),
		slog.String("call_id", resp.CallID()),
		slog.String("cseq", resp.Header("CSeq")),
		slog.String("retry_after", resp.Header("Retry-After")),
		slog.String("warning", resp.Header("Warning")),
		slog.String("reason_hdr", resp.Header("Reason")),
		slog.String("www_auth", resp.Header("WWW-Authenticate")),
		slog.String("server", resp.Header("Server")),
		slog.String("via", strings.Join(resp.HeaderValues("Via"), " | ")),
	}, c.secStatsAttrs()...)
	c.logger.Warn("IMS re-REGISTER rejected by carrier P-CSCF", rejArgs...)
	return &sipStatusError{
		StatusCode: resp.StatusCode,
		Reason:     resp.Reason,
		RetryAfter: retryAfter,
	}
}

func (c *Client) buildRegisterMessage(fromTag string, expires int, viaPort, contactPort uint16, secClient secagree.ClientParams, useProtected bool, authHdr, secVerify string) *Message {
	c.mu.RLock()
	regCID := c.regCallID
	c.mu.RUnlock()

	realm := c.line.IMSRealm()
	imsiURI := fmt.Sprintf("sip:%s@%s", c.line.IMSI, realm)
	hostStr := formatSIPHost(c.localIP)

	cseq := c.regCSeq.Add(1)
	msg := &Message{
		Method:     "REGISTER",
		RequestURI: "sip:" + realm,
	}
	msg.AddHeader("Via", fmt.Sprintf("SIP/2.0/TCP %s:%d;branch=%s;rport", hostStr, viaPort, NewBranch()))
	msg.AddHeader("Max-Forwards", "70")
	msg.AddHeader("From", fmt.Sprintf("<%s>;tag=%s", imsiURI, fromTag))
	msg.AddHeader("To", fmt.Sprintf("<%s>", imsiURI))
	msg.AddHeader("Call-ID", regCID)
	msg.AddHeader("CSeq", fmt.Sprintf("%d REGISTER", cseq))

	// Contact with 3GPP VoWiFi MMTel + SMS-over-IP feature tags (+sip.instance IMEI URN if IMEI configured)
	contactParams := `;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";+g.3gpp.smsip;audio`
	if len(c.line.IMEI) >= 14 {
		tac := c.line.IMEI[0:8]
		snr := c.line.IMEI[8:14]
		svn := "0"
		if len(c.line.IMEI) >= 15 {
			svn = c.line.IMEI[14:15]
		}
		contactParams += fmt.Sprintf(`;+sip.instance="<urn:gsma:imei:%s-%s-%s>"`, tac, snr, svn)
	}
	msg.AddHeader("Contact", fmt.Sprintf("<sip:%s@%s:%d;transport=tcp>%s;expires=%d",
		c.contactUser, hostStr, contactPort, contactParams, expires))
	msg.AddHeader("Expires", fmt.Sprintf("%d", expires))
	msg.AddHeader("User-Agent", c.userAgent)
	msg.AddHeader("Allow", "INVITE, ACK, CANCEL, BYE, PRACK, UPDATE, OPTIONS, MESSAGE, NOTIFY")

	if useProtected && secVerify != "" {
		msg.AddHeader("Require", "sec-agree")
		msg.AddHeader("Proxy-Require", "sec-agree")
		msg.AddHeader("Supported", "path, gruu, sec-agree, 100rel, precondition")
		msg.AddHeader("Security-Client", secClient.FormatSecurityClient())
		msg.AddHeader("Security-Verify", secVerify)
	} else {
		msg.AddHeader("Security-Client", secClient.FormatSecurityClient())
		msg.AddHeader("Require", "sec-agree")
		msg.AddHeader("Proxy-Require", "sec-agree")
		msg.AddHeader("Supported", "path, gruu, sec-agree, 100rel, precondition")
	}

	pani := BuildPANI(
		c.line.MCC,
		c.line.PANIConfig.RawOverride,
		c.line.PANIConfig.AccessType,
		c.line.PANIConfig.CountryEnable || c.line.PANIConfig.RawOverride == "",
		c.line.PANIConfig.CountryCode,
		c.line.PANIConfig.NodeIDEnable,
		c.line.PANIConfig.NodeID,
	)
	if pani != "" {
		msg.AddHeader("P-Access-Network-Info", pani)
	}

	if authHdr != "" {
		msg.AddHeader("Authorization", authHdr)
	} else {
		// Initial REGISTER carries empty Authorization with username & realm per 3GPP TS 24.229 §5.1.1.2
		msg.AddHeader("Authorization", fmt.Sprintf(`Digest username="%s@%s", realm="%s", nonce="", uri="sip:%s", response=""`,
			c.line.IMSI, realm, realm, realm))
	}
	return msg
}

func (c *Client) learnRegistration200(resp *Message) {
	sRoutes := resp.HeaderValues("Service-Route")
	pAssoc := resp.HeaderValues("P-Associated-URI")

	var learnedMSISDN string
	var primaryURI string
	for _, rawVal := range pAssoc {
		for _, item := range strings.Split(rawVal, ",") {
			item = strings.TrimSpace(item)
			if primaryURI == "" && strings.HasPrefix(strings.ToLower(item), "<sip:") {
				primaryURI = item
			}
			if m := msisdnURIRe.FindStringSubmatch(item); len(m) == 2 && learnedMSISDN == "" {
				num := m[1]
				// Don't mistake the 15-digit IMSI for MSISDN
				if strings.TrimPrefix(num, "+") != c.line.IMSI {
					learnedMSISDN = num
				}
			}
		}
	}

	hdrExp, contactExp := ExtractRegistrationExpires(resp, c.contactUser)
	effExp := contactExp
	if effExp <= 0 {
		effExp = hdrExp
	}
	if effExp <= 0 {
		effExp = 600
	}

	c.mu.Lock()
	if len(sRoutes) > 0 {
		c.serviceRoutes = sRoutes
	}
	if primaryURI != "" {
		c.associatedURI = primaryURI
	}
	if learnedMSISDN != "" {
		c.msisdn = learnedMSISDN
	}
	c.grantedExpires = effExp
	c.regExpiresAt = time.Now().Add(time.Duration(effExp) * time.Second)
	msisdnOut := c.msisdn
	if msisdnOut == "" {
		msisdnOut = c.line.MSISDN
	}
	c.mu.Unlock()

	c.logger.Info("IMS REGISTER 200 OK!",
		slog.String("msisdn", msisdnOut),
		slog.String("associated_uri", primaryURI),
		slog.Int("service_routes", len(sRoutes)),
		slog.Int("expires_hdr", hdrExp),
		slog.Int("contact_expires", contactExp),
		slog.Int("effective_expires", effExp),
		slog.String("contacts", strings.Join(resp.HeaderValues("Contact"), " | ")),
		slog.String("p_associated_uris", strings.Join(pAssoc, " | ")),
		slog.String("service_route_list", strings.Join(sRoutes, " | ")),
	)
	if c.onRegistered != nil {
		c.onRegistered(msisdnOut)
	}
}

// DecorateProtectedRequest stamps common 3GPP VoWiFi headers (Via, Service-Route, Security-Verify, P-Preferred-Identity, PANI, Contact)
// onto an outbound SIP request (MESSAGE, INVITE, ACK, BYE, RP-ACK) sent over the protected P-CSCF link.
func (c *Client) DecorateProtectedRequest(req *Message, extraContactParams string) {
	c.mu.RLock()
	hasSec := c.hasSecAgree
	secVerify := c.secSrv.RawHeader
	routes := append([]string(nil), c.serviceRoutes...)
	assoc := c.associatedURI
	c.mu.RUnlock()

	hostStr := formatSIPHost(c.localIP)
	viaPort := uint16(5060)
	contactPort := uint16(5060)
	if hasSec {
		viaPort = c.secCli.PortC
		contactPort = c.secCli.PortS
	}

	req.SetHeader("Via", fmt.Sprintf("SIP/2.0/TCP %s:%d;branch=%s;rport", hostStr, viaPort, NewBranch()))
	req.SetHeader("Max-Forwards", "70")
	for _, sr := range routes {
		req.AddHeader("Route", sr)
	}
	if assoc != "" {
		req.SetHeader("P-Preferred-Identity", assoc)
	}
	if hasSec && secVerify != "" {
		req.SetHeader("Security-Verify", secVerify)
		req.SetHeader("Require", "sec-agree")
		req.SetHeader("Proxy-Require", "sec-agree")
	}
	pani := BuildPANI(
		c.line.MCC,
		c.line.PANIConfig.RawOverride,
		c.line.PANIConfig.AccessType,
		c.line.PANIConfig.CountryEnable || c.line.PANIConfig.RawOverride == "",
		c.line.PANIConfig.CountryCode,
		c.line.PANIConfig.NodeIDEnable,
		c.line.PANIConfig.NodeID,
	)
	if pani != "" {
		req.SetHeader("P-Access-Network-Info", pani)
	}
	req.SetHeader("User-Agent", c.userAgent)
	req.SetHeader("Contact", fmt.Sprintf("<sip:%s@%s:%d;transport=tcp>%s", c.contactUser, hostStr, contactPort, extraContactParams))
}

// VoiceContactHeader formats the 3GPP MMTel voice Contact header (including +sip.instance IMEI URN when configured).
func (c *Client) VoiceContactHeader() string {
	c.mu.RLock()
	hasSec := c.hasSecAgree
	portS := c.secCli.PortS
	c.mu.RUnlock()

	contactPort := uint16(5060)
	if hasSec {
		contactPort = portS
	}
	hostStr := formatSIPHost(c.localIP)
	params := `;+g.3gpp.icsi-ref="urn%3Aurn-7%3A3gpp-service.ims.icsi.mmtel";audio`
	if len(c.line.IMEI) >= 14 {
		tac := c.line.IMEI[0:8]
		snr := c.line.IMEI[8:14]
		svn := "0"
		if len(c.line.IMEI) >= 15 {
			svn = c.line.IMEI[14:15]
		}
		params += fmt.Sprintf(`;+sip.instance="<urn:gsma:imei:%s-%s-%s>"`, tac, snr, svn)
	}
	return fmt.Sprintf("<sip:%s@%s:%d;transport=tcp>%s", c.contactUser, hostStr, contactPort, params)
}

// DecorateInDialogRequest stamps headers onto an in-dialog request (ACK, BYE) using dialog Record-Route entries
// per RFC 3261 §12.2.1.1 (falling back to registration Service-Route only if dialogRoutes is empty).
func (c *Client) DecorateInDialogRequest(req *Message, dialogRoutes []string, isVoice bool) {
	c.mu.RLock()
	hasSec := c.hasSecAgree
	secVerify := c.secSrv.RawHeader
	viaPortS := c.secCli.PortS
	viaPortC := c.secCli.PortC
	fallbackRoutes := append([]string(nil), c.serviceRoutes...)
	c.mu.RUnlock()

	hostStr := formatSIPHost(c.localIP)
	viaPort := uint16(5060)
	contactPort := uint16(5060)
	if hasSec {
		viaPort = viaPortC
		contactPort = viaPortS
	}

	req.SetHeader("Via", fmt.Sprintf("SIP/2.0/TCP %s:%d;branch=%s;rport", hostStr, viaPort, NewBranch()))
	req.SetHeader("Max-Forwards", "70")
	routesToUse := dialogRoutes
	if len(routesToUse) == 0 {
		routesToUse = fallbackRoutes
	}
	for _, r := range routesToUse {
		req.AddHeader("Route", r)
	}
	if hasSec && secVerify != "" {
		req.SetHeader("Security-Verify", secVerify)
		req.SetHeader("Require", "sec-agree")
		req.SetHeader("Proxy-Require", "sec-agree")
	}
	pani := BuildPANI(
		c.line.MCC,
		c.line.PANIConfig.RawOverride,
		c.line.PANIConfig.AccessType,
		c.line.PANIConfig.CountryEnable || c.line.PANIConfig.RawOverride == "",
		c.line.PANIConfig.CountryCode,
		c.line.PANIConfig.NodeIDEnable,
		c.line.PANIConfig.NodeID,
	)
	if pani != "" {
		req.SetHeader("P-Access-Network-Info", pani)
	}
	req.SetHeader("User-Agent", c.userAgent)
	if isVoice {
		req.SetHeader("Contact", c.VoiceContactHeader())
	} else {
		req.SetHeader("Contact", fmt.Sprintf("<sip:%s@%s:%d;transport=tcp>", c.contactUser, hostStr, contactPort))
	}
}

func (c *Client) NextCSeq() uint32 {
	return c.outCSeq.Add(1)
}

// WriteProtected writes a raw SIP request or response directly on the established protected TCP connection to the P-CSCF
// (reusing the exact registered IMS TCP socket, avoiding EADDRINUSE or unresolvable internal SMSC FQDN DNS failures!).
func (c *Client) WriteProtected(msg *Message) error {
	c.mu.RLock()
	conn := c.protConn
	c.mu.RUnlock()
	if conn == nil {
		return fmt.Errorf("ims: protected P-CSCF connection not open")
	}

	raw := msg.Bytes()
	c.logger.Debug("IMS SIP TX (protected)",
		slog.String("summary", msg.Summary()),
		slog.String("call_id", msg.CallID()),
		slog.String("cseq", msg.Header("CSeq")),
		slog.String("local", connAddr(conn.LocalAddr())),
		slog.String("remote", connAddr(conn.RemoteAddr())),
		slog.Int("bytes", len(raw)),
		slog.String("sip", msg.DebugString()),
	)

	c.protWriteM.Lock()
	defer c.protWriteM.Unlock()
	_ = conn.SetWriteDeadline(time.Now().Add(8 * time.Second))
	_, err := conn.Write(raw)
	if err != nil {
		c.logger.Warn("IMS SIP protected write failed",
			slog.String("summary", msg.Summary()),
			slog.String("call_id", msg.CallID()),
			slog.String("err", err.Error()),
		)
	}
	return err
}

// SendRequestAndWait transmits an outbound SIP request on the protected P-CSCF stream and awaits its final (>= 200) response.
func (c *Client) SendRequestAndWait(ctx context.Context, req *Message, timeout time.Duration) (*Message, error) {
	_, method := req.CSeq()
	txKey := req.CallID() + "|" + method
	respCh := make(chan *Message, 4)

	c.mu.Lock()
	c.pendingTx[txKey] = respCh
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pendingTx, txKey)
		c.mu.Unlock()
	}()

	if err := c.WriteProtected(req); err != nil {
		return nil, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.stopCh:
			return nil, fmt.Errorf("ims client closed")
		case <-timer.C:
			args := append([]any{
				slog.String("method", method),
				slog.String("call_id", req.CallID()),
				slog.String("cseq", req.Header("CSeq")),
				slog.Duration("timeout", timeout),
			}, c.secStatsAttrs()...)
			c.logger.Warn("IMS SIP transaction timed out waiting for final response", args...)
			return nil, fmt.Errorf("sip %s timed out waiting for P-CSCF response", method)
		case resp := <-respCh:
			if resp.StatusCode >= 100 && resp.StatusCode < 200 {
				c.logger.Debug("IMS SIP provisional response",
					slog.String("method", method),
					slog.Int("status", resp.StatusCode),
					slog.String("reason", resp.Reason),
					slog.String("call_id", req.CallID()),
				)
				continue // Ignore provisional 100/180/183 here (call INVITE handler uses custom callback if needed)
			}
			return resp, nil
		}
	}
}

// SendInviteAndWait transmits an outbound INVITE on the protected P-CSCF stream,
// acknowledges reliable provisional responses (RFC 3262) with PRACK, and awaits
// the final response. Regular requests such as REGISTER/SMS keep using
// SendRequestAndWait and do not need this extra provisional handling.
// onProvisional, when non-nil, is invoked for every provisional response
// (including reliable ones) before PRACK processing; callers use it to retain
// an SDP answer carried by an early 183/180 when the final 200 has no body.
func (c *Client) SendInviteAndWait(ctx context.Context, req *Message, timeout time.Duration, onProvisional func(*Message)) (*Message, error) {
	inviteCSeq, method := req.CSeq()
	if method != "INVITE" {
		return nil, fmt.Errorf("ims: SendInviteAndWait requires INVITE, got %q", method)
	}
	txKey := req.CallID() + "|" + method
	respCh := make(chan *Message, 8)

	c.mu.Lock()
	c.pendingTx[txKey] = respCh
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		delete(c.pendingTx, txKey)
		c.mu.Unlock()
	}()

	if err := c.WriteProtected(req); err != nil {
		return nil, err
	}

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	var lastRSeq uint32
	for {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-c.stopCh:
			return nil, fmt.Errorf("ims client closed")
		case <-timer.C:
			args := append([]any{
				slog.String("method", method),
				slog.String("call_id", req.CallID()),
				slog.String("cseq", req.Header("CSeq")),
				slog.Duration("timeout", timeout),
			}, c.secStatsAttrs()...)
			c.logger.Warn("IMS SIP transaction timed out waiting for final response", args...)
			return nil, fmt.Errorf("sip %s timed out waiting for P-CSCF response", method)
		case resp := <-respCh:
			if resp.StatusCode >= 100 && resp.StatusCode < 200 {
				if onProvisional != nil {
					onProvisional(resp)
				}
				rseqText := strings.TrimSpace(resp.Header("RSeq"))
				c.logger.Debug("IMS SIP provisional response",
					slog.String("method", method),
					slog.Int("status", resp.StatusCode),
					slog.String("reason", resp.Reason),
					slog.String("call_id", req.CallID()),
					slog.String("require", resp.Header("Require")),
					slog.String("rseq", rseqText),
				)
				if rseqText == "" {
					continue
				}
				rseq64, perr := strconv.ParseUint(rseqText, 10, 32)
				if perr != nil {
					c.logger.Warn("ignoring reliable IMS provisional response with invalid RSeq",
						slog.String("call_id", req.CallID()),
						slog.String("rseq", rseqText),
					)
					continue
				}
				rseq := uint32(rseq64)
				if rseq <= lastRSeq {
					continue // retransmission of a reliable provisional we already PRACKed
				}
				prack, berr := buildPRACKRequest(req, resp, inviteCSeq, c.NextCSeq())
				if berr != nil {
					c.logger.Warn("failed to build IMS PRACK",
						slog.String("call_id", req.CallID()),
						slog.Int("status", resp.StatusCode),
						slog.String("err", berr.Error()),
					)
					continue
				}
				c.DecorateInDialogRequest(prack, ExtractDialogRouteSet(resp, true), true)
				if werr := c.WriteProtected(prack); werr != nil {
					c.logger.Warn("failed to send IMS PRACK",
						slog.String("call_id", req.CallID()),
						slog.Int("status", resp.StatusCode),
						slog.String("err", werr.Error()),
					)
					continue
				}
				lastRSeq = rseq
				c.logger.Debug("sent IMS PRACK for reliable provisional response",
					slog.String("call_id", req.CallID()),
					slog.Int("status", resp.StatusCode),
					slog.String("rseq", rseqText),
					slog.String("rack", prack.Header("RAck")),
				)
				continue
			}
			return resp, nil
		}
	}
}

// buildPRACKRequest constructs the PRACK for a reliable provisional response
// (RFC 3262). The caller decorates it with the dialog route set before sending.
func buildPRACKRequest(inv, prov *Message, inviteCSeq, prackCSeq uint32) (*Message, error) {
	if inv == nil || prov == nil {
		return nil, fmt.Errorf("ims: nil INVITE or provisional response")
	}
	rseq := strings.TrimSpace(prov.Header("RSeq"))
	if rseq == "" {
		return nil, fmt.Errorf("ims: provisional response has no RSeq")
	}
	if _, err := strconv.ParseUint(rseq, 10, 32); err != nil {
		return nil, fmt.Errorf("ims: invalid RSeq %q", rseq)
	}
	target := firstContactURI(prov)
	if target == "" {
		target = inv.RequestURI
	}
	to := prov.Header("To")
	if strings.TrimSpace(to) == "" {
		to = inv.Header("To")
	}
	prack := &Message{
		Method:     "PRACK",
		RequestURI: target,
	}
	prack.SetHeader("From", inv.Header("From"))
	prack.SetHeader("To", to)
	prack.SetHeader("Call-ID", inv.CallID())
	prack.SetHeader("CSeq", fmt.Sprintf("%d PRACK", prackCSeq))
	prack.SetHeader("RAck", fmt.Sprintf("%s %d INVITE", rseq, inviteCSeq))
	return prack, nil
}

// firstContactURI returns the first bare Contact URI from a SIP message.
func firstContactURI(msg *Message) string {
	if msg == nil {
		return ""
	}
	for _, raw := range msg.HeaderValues("Contact") {
		for _, item := range splitHeaderContacts(raw) {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if left := strings.IndexByte(item, '<'); left >= 0 {
				if right := strings.IndexByte(item[left+1:], '>'); right >= 0 {
					return strings.TrimSpace(item[left+1 : left+1+right])
				}
			}
			if semi := strings.IndexByte(item, ';'); semi >= 0 {
				item = item[:semi]
			}
			if item = strings.TrimSpace(item); item != "" {
				return item
			}
		}
	}
	return ""
}

func (c *Client) acceptInboundLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if !c.isClosed() {
				c.logger.Warn("IMS port_s listener accept error", slog.String("err", err.Error()))
			}
			return
		}
		c.logger.Debug("accepted inbound P-CSCF TCP connection on port_s",
			slog.String("local", connAddr(conn.LocalAddr())),
			slog.String("remote", connAddr(conn.RemoteAddr())),
		)
		go c.readStreamLoop(conn, "inbound-port_s")
	}
}

func (c *Client) readStreamLoop(conn net.Conn, connLabel string) {
	defer conn.Close()
	reader := bufio.NewReader(conn)
	var connWriteMu sync.Mutex

	replyOnThisConn := func(resp *Message) error {
		raw := resp.Bytes()
		c.logger.Debug("IMS SIP TX (reply)",
			slog.String("conn", connLabel),
			slog.String("summary", resp.Summary()),
			slog.Int("status", resp.StatusCode),
			slog.String("reason", resp.Reason),
			slog.String("call_id", resp.CallID()),
			slog.String("cseq", resp.Header("CSeq")),
			slog.String("local", connAddr(conn.LocalAddr())),
			slog.String("remote", connAddr(conn.RemoteAddr())),
			slog.Int("bytes", len(raw)),
			slog.String("sip", resp.DebugString()),
		)
		connWriteMu.Lock()
		defer connWriteMu.Unlock()
		_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
		_, err := conn.Write(raw)
		if err != nil {
			c.logger.Warn("IMS SIP reply write failed",
				slog.String("conn", connLabel),
				slog.Int("status", resp.StatusCode),
				slog.String("call_id", resp.CallID()),
				slog.String("err", err.Error()),
			)
		}
		return err
	}

	for {
		msg, err := ReadSIPMessageFromStream(reader)
		if err != nil {
			c.mu.RLock()
			closed := c.closed
			isActiveProt := (conn == c.protConn)
			c.mu.RUnlock()
			args := append([]any{
				slog.String("conn", connLabel),
				slog.String("local", connAddr(conn.LocalAddr())),
				slog.String("remote", connAddr(conn.RemoteAddr())),
				slog.String("err", err.Error()),
			}, c.secStatsAttrs()...)
			if !closed && isActiveProt {
				c.logger.Warn("IMS SIP TCP stream closed/error", args...)
				select {
				case c.connLostCh <- struct{}{}:
				default:
				}
			} else {
				c.logger.Debug("IMS SIP TCP stream closed", args...)
			}
			return
		}
		if msg.IsResponse {
			_, method := msg.CSeq()
			txKey := msg.CallID() + "|" + method
			c.mu.RLock()
			ch := c.pendingTx[txKey]
			c.mu.RUnlock()
			c.logger.Debug("IMS SIP RX (response)",
				slog.String("conn", connLabel),
				slog.Int("status", msg.StatusCode),
				slog.String("reason", msg.Reason),
				slog.String("call_id", msg.CallID()),
				slog.String("cseq", msg.Header("CSeq")),
				slog.Bool("matched_tx", ch != nil),
				slog.String("sip", msg.DebugString()),
			)
			if ch != nil {
				select {
				case ch <- msg:
				default:
				}
			} else {
				c.logger.Debug("unmatched inbound IMS SIP response",
					slog.Int("status", msg.StatusCode),
					slog.String("call_id", msg.CallID()),
					slog.String("cseq", msg.Header("CSeq")),
				)
			}
			continue
		}

		c.logger.Debug("IMS SIP RX (request)",
			slog.String("conn", connLabel),
			slog.String("method", msg.Method),
			slog.String("req_uri", msg.RequestURI),
			slog.String("call_id", msg.CallID()),
			slog.String("cseq", msg.Header("CSeq")),
			slog.String("from", msg.Header("From")),
			slog.String("to", msg.Header("To")),
			slog.String("sip", msg.DebugString()),
		)

		// Inbound SIP Request from P-CSCF (e.g. MT SMS MESSAGE, MT Call INVITE, OPTIONS, NOTIFY, BYE)
		if msg.Method == "OPTIONS" {
			resp := BuildResponseFor(msg, 200, "OK")
			_ = replyOnThisConn(resp)
			c.logger.Debug("replied 200 OK to P-CSCF OPTIONS keepalive",
				slog.String("conn", connLabel),
				slog.String("call_id", msg.CallID()),
			)
			continue
		}
		c.logger.Info("received inbound IMS SIP request",
			slog.String("conn", connLabel),
			slog.String("method", msg.Method),
			slog.String("req_uri", msg.RequestURI),
			slog.String("call_id", msg.CallID()),
			slog.String("cseq", msg.Header("CSeq")),
			slog.String("from", msg.Header("From")),
			slog.String("to", msg.Header("To")),
			slog.String("require", msg.Header("Require")),
			slog.String("supported", msg.Header("Supported")),
			slog.String("content_type", msg.Header("Content-Type")),
			slog.Int("body_bytes", len(msg.Body)),
		)
		if c.onRequest != nil {
			go c.onRequest(msg, replyOnThisConn)
		} else {
			_ = replyOnThisConn(BuildResponseFor(msg, 200, "OK"))
		}
	}
}

func (c *Client) sendCRLFKeepalive() {
	c.mu.RLock()
	conn := c.protConn
	c.mu.RUnlock()
	if conn == nil {
		return
	}
	c.protWriteM.Lock()
	_ = conn.SetWriteDeadline(time.Now().Add(3 * time.Second))
	_, err := conn.Write([]byte("\r\n\r\n"))
	c.protWriteM.Unlock()
	if err != nil {
		c.logger.Warn("IMS SIP TCP CRLF keepalive write failed",
			slog.String("local", connAddr(conn.LocalAddr())),
			slog.String("remote", connAddr(conn.RemoteAddr())),
			slog.String("err", err.Error()),
		)
		return
	}
	args := append([]any{
		slog.String("local", connAddr(conn.LocalAddr())),
		slog.String("remote", connAddr(conn.RemoteAddr())),
	}, c.secStatsAttrs()...)
	c.logger.Debug("IMS SIP TCP CRLF keepalive sent", args...)
}

// Close sends a best-effort `Expires: 0` de-REGISTER to the P-CSCF, removes IPsec packet filters, and closes sockets.
func (c *Client) Close() {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	close(c.stopCh)
	hasSec := c.hasSecAgree
	curSecCli := c.secCli
	basePort := c.basePort
	secVerify := c.secSrv.RawHeader
	hasAuth := c.hasLastAuth
	lastChl := c.lastChallenge
	lastRES := append([]byte(nil), c.lastRES...)
	var nextNC uint32
	if hasAuth {
		c.authNC++
		nextNC = c.authNC
	}
	ln := c.serverLn
	conn := c.protConn
	c.mu.Unlock()

	if conn != nil && hasSec {
		candSecCli := secagree.NextRekeyClientParams(curSecCli, basePort)
		authHdr := ""
		if hasAuth {
			realm := c.line.IMSRealm()
			username := c.line.IMSI + "@" + realm
			reqURI := "sip:" + realm
			authHdr = BuildDigestAuthorization(username, lastChl.Realm, "REGISTER", reqURI, lastRES, lastChl, nextNC, nil)
		}
		deReg := c.buildRegisterMessage(RandomHex(6), 0, curSecCli.PortC, curSecCli.PortS, candSecCli, true, authHdr, secVerify)
		_ = c.WriteProtected(deReg)
		// Allow gVisor VirtualNIC txLoop to encrypt and transmit the de-REGISTER ESP packet before tearing down filters.
		time.Sleep(40 * time.Millisecond)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if conn != nil {
		_ = conn.Close()
	}
	c.vnic.SetFilters(nil, nil)
}

// BuildResponseFor creates a SIP response copying Via, Record-Route (for 18x/2xx), From, To (adding tag if absent), Call-ID, and CSeq from req.
func BuildResponseFor(req *Message, code int, reason string) *Message {
	return BuildResponseForWithTag(req, code, reason, "")
}

// BuildResponseForWithTag creates a SIP response copying Via, Record-Route (for 18x/2xx), From, To (using toTag when absent), Call-ID, and CSeq from req.
func BuildResponseForWithTag(req *Message, code int, reason, toTag string) *Message {
	resp := &Message{
		IsResponse: true,
		StatusCode: code,
		Reason:     reason,
	}
	for _, v := range req.HeaderValues("Via") {
		resp.AddHeader("Via", v)
	}
	if code >= 180 && code < 300 {
		for _, rr := range req.HeaderValues("Record-Route") {
			resp.AddHeader("Record-Route", rr)
		}
	}
	resp.AddHeader("From", req.Header("From"))
	toVal := req.Header("To")
	if code > 100 && !strings.Contains(strings.ToLower(toVal), ";tag=") {
		if toTag == "" {
			toTag = RandomHex(6)
		}
		toVal += ";tag=" + toTag
	}
	resp.AddHeader("To", toVal)
	resp.AddHeader("Call-ID", req.CallID())
	resp.AddHeader("CSeq", req.Header("CSeq"))
	return resp
}

func formatSIPHost(ip netip.Addr) string {
	if ip.Is6() {
		return "[" + ip.String() + "]"
	}
	return ip.String()
}
