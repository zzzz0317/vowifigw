package ims

import (
	"context"
	"fmt"
	"log/slog"
	"strings"
	"sync"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	"github.com/zzzz0317/vowifigw/internal/hal"
	"github.com/zzzz0317/vowifigw/internal/ims/ua"
	"github.com/zzzz0317/vowifigw/internal/logging"
	"github.com/zzzz0317/vowifigw/internal/notify"
	"github.com/zzzz0317/vowifigw/internal/sipserver"
	"github.com/zzzz0317/vowifigw/internal/sms"
	"github.com/zzzz0317/vowifigw/internal/store"
)

type activeLineSession struct {
	line   config.LineConfig
	client *ua.Client
	cancel context.CancelFunc
}

// Coordinator implements supervisor.OnLineHook, seamlessly wiring each SIM's ePDG VirtualNIC
// into its own IMS SIP UA, 3GPP SMS Engine, local SIP/WebRTC Server, and Push Notifier!
type Coordinator struct {
	cfgMgr *config.Manager
	logHub *logging.Hub
	smsEng *sms.Engine
	sipSrv *sipserver.Server
	push   *notify.Dispatcher

	mu       sync.RWMutex
	sessions map[string]*activeLineSession
}

func NewCoordinator(
	cfgMgr *config.Manager,
	logHub *logging.Hub,
	smsEng *sms.Engine,
	sipSrv *sipserver.Server,
	push *notify.Dispatcher,
) *Coordinator {
	return &Coordinator{
		cfgMgr:   cfgMgr,
		logHub:   logHub,
		smsEng:   smsEng,
		sipSrv:   sipSrv,
		push:     push,
		sessions: make(map[string]*activeLineSession),
	}
}

func (c *Coordinator) OnTunnelUp(
	parentCtx context.Context,
	line config.LineConfig,
	auth hal.Authenticator,
	tun *epdg.Tunnel,
	updateIMS func(registered bool, msisdn, errReason string),
) {
	c.OnTunnelDown(line.ID)

	snap := tun.Status()
	vnic := tun.VirtualNIC()
	if vnic == nil || len(snap.PCSCF) == 0 {
		updateIMS(false, "", "ePDG tunnel connected without usable P-CSCF")
		return
	}

	ctx, cancel := context.WithCancel(parentCtx)
	coordLogger := c.logHub.ForLine("ims.coord", line.ID, line.USBPortPath, line.ICCID, line.IMSI)
	uaLogger := c.logHub.ForLine("ims.ua", line.ID, line.USBPortPath, line.ICCID, line.IMSI)
	var globalDefaultUA string
	if c.cfgMgr != nil {
		globalDefaultUA = c.cfgMgr.Snapshot().SIP.DefaultUserAgent
		if fresh, ok := c.cfgMgr.GetLine(line.ID); ok {
			line = fresh
		}
	}
	effectiveUA := config.ResolveUserAgent(line.UserAgent, globalDefaultUA)
	coordLogger.Debug("attaching IMS UA to ePDG tunnel",
		slog.String("pcscfs", strings.Join(snap.PCSCF, ", ")),
		slog.String("inner_v4", snap.InnerIPv4),
		slog.String("inner_v6", snap.InnerIPv6),
		slog.String("user_agent", effectiveUA),
	)

	var client *ua.Client
	var lb *sipserver.LineBridge

	var err error
	client, err = ua.NewClient(ua.Options{
		Line:      line,
		UserAgent: effectiveUA,
		VNIC:      vnic,
		PCSCFs:    snap.PCSCF,
		Auth:      auth,
		Logger:    uaLogger,
		OnRegistered: func(learnedMSISDN string) {
			if c.cfgMgr != nil {
				if fresh, ok := c.cfgMgr.GetLine(line.ID); ok {
					line = fresh
				}
			}
			if learnedMSISDN != "" && learnedMSISDN != line.MSISDN {
				line.MSISDN = learnedMSISDN
				_, _ = c.cfgMgr.UpsertLine(line)
			}
			updateIMS(true, learnedMSISDN, "")
		},
		OnRefreshError: func(reason string) {
			updateIMS(false, "", "recovering IMS: "+reason)
		},
		OnRequest: func(req *ua.Message, replyFn func(*ua.Message) error) {
			switch req.Method {
			case "MESSAGE":
				c.smsEng.HandleInboundSIPMessage(ctx, line, client, req, replyFn)
			default:
				if c.sipSrv != nil && lb != nil {
					c.sipSrv.HandleInboundIMSRequest(line, lb, req, replyFn)
				} else {
					_ = replyFn(ua.BuildResponseFor(req, 200, "OK"))
				}
			}
		},
	})
	if err != nil {
		cancel()
		updateIMS(false, "", err.Error())
		return
	}

	lb = &sipserver.LineBridge{
		Line: line,
		IMS:  client,
		VNIC: vnic,
		SendMOSMS: func(sendCtx context.Context, to, text string) error {
			_, serr := c.smsEng.SendMOSMS(sendCtx, line, client, to, text)
			return serr
		},
	}

	c.mu.Lock()
	c.sessions[line.ID] = &activeLineSession{
		line:   line,
		client: client,
		cancel: cancel,
	}
	c.mu.Unlock()

	if c.sipSrv != nil {
		c.sipSrv.RegisterActiveLine(lb)
	}

	if err := client.RegisterAndServe(ctx); err != nil && ctx.Err() == nil {
		coordLogger.Warn("IMS unrecoverable inside current ePDG tunnel — closing ePDG tunnel to trigger clean worker reconnect", slog.String("err", err.Error()))
		updateIMS(false, "", err.Error())
		_ = tun.Close()
	}
}

func (c *Coordinator) OnTunnelDown(lineID string) {
	if c.sipSrv != nil {
		c.sipSrv.UnregisterActiveLine(lineID)
	}
	c.mu.Lock()
	sess, ok := c.sessions[lineID]
	if ok {
		delete(c.sessions, lineID)
	}
	c.mu.Unlock()

	if ok && sess != nil {
		c.logHub.ForLine("ims.coord", sess.line.ID, sess.line.USBPortPath, sess.line.ICCID, sess.line.IMSI).
			Debug("tearing down IMS session on tunnel down")
		sess.cancel()
		sess.client.Close()
	}
}

// SendSMS dispatches an outbound MO SMS on a registered line (called by REST API / WebUI).
func (c *Coordinator) SendSMS(ctx context.Context, lineID, toNumber, body string) (store.MessageRecord, error) {
	c.mu.RLock()
	sess := c.sessions[lineID]
	c.mu.RUnlock()
	if sess == nil || sess.client == nil {
		return store.MessageRecord{}, fmt.Errorf("line %s is not registered to IMS", lineID)
	}
	// Always pull freshest SMSC/MSISDN from config
	line, ok := c.cfgMgr.GetLine(lineID)
	if !ok {
		line = sess.line
	}
	return c.smsEng.SendMOSMS(ctx, line, sess.client, toNumber, body)
}
