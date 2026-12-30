package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	"github.com/zzzz0317/vowifigw/internal/epdg/socks5"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

type lineAlertState struct {
	lineID              string
	name                string
	imsi                string
	msisdn              string
	online              bool
	incidentActive      bool
	alertSent           bool
	incidentStartedAt   time.Time
	lastAlertAt         time.Time
	currentPhase        supervisor.LinePhase
	currentReasonCode   string
	currentReasonText   string
	lastFaultPhase      supervisor.LinePhase
	lastFaultReasonCode string
	lastFaultReason     string
	lastFaultTunnelDown bool
}

// Dispatcher asynchronously delivers inbound SMS, incoming Call, and line disconnect/recovery push alerts
// to Webhook & Telegram without ever blocking the IMS, SMS, or supervisor workers.
type Dispatcher struct {
	cfgMgr         *config.Manager
	client         *http.Client
	logger         *slog.Logger
	nowFn          func() time.Time
	sendTelegramFn func(tg config.TelegramConfig, htmlText string)

	alertMu           sync.Mutex
	ctx               context.Context
	startupGraceUntil time.Time
	lineAlerts        map[string]*lineAlertState
}

func NewDispatcher(cfgMgr *config.Manager, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &Dispatcher{
		cfgMgr:     cfgMgr,
		client:     &http.Client{Timeout: 8 * time.Second},
		logger:     logger,
		nowFn:      time.Now,
		lineAlerts: make(map[string]*lineAlertState),
	}
}

// SetContext attaches the application lifecycle context so graceful shutdown transitions
// never emit spurious disconnect alerts.
func (d *Dispatcher) SetContext(ctx context.Context) {
	d.alertMu.Lock()
	d.ctx = ctx
	d.alertMu.Unlock()
}

func (d *Dispatcher) inStartupGraceLocked(now time.Time) bool {
	return !d.startupGraceUntil.IsZero() && now.Before(d.startupGraceUntil)
}

func formatStartupMessage(lang string, enabledLines []config.LineConfig) string {
	zh := lang == "zh-CN"
	var b strings.Builder
	if zh {
		fmt.Fprintf(&b, "🚀 <b>VoWiFiGW 正在启动</b>\n<b>启用线路:</b> <code>%d</code>", len(enabledLines))
	} else {
		fmt.Fprintf(&b, "🚀 <b>VoWiFiGW Starting</b>\n<b>Enabled lines:</b> <code>%d</code>", len(enabledLines))
	}
	for _, l := range enabledLines {
		label := strings.TrimSpace(l.Name)
		if label == "" {
			label = "Line #" + l.ID
		}
		if l.MSISDN != "" {
			label += " (" + l.MSISDN + ")"
		}
		fmt.Fprintf(&b, "\n• <code>%s</code>", html.EscapeString(label))
	}
	return b.String()
}

// NotifyStartup sends a startup Telegram notification (when disconnect alerts are enabled)
// and suppresses transient disconnect/fault alerts during grace so initial USB probing
// and tunnel establishment do not trigger false alarms.
func (d *Dispatcher) NotifyStartup(grace time.Duration) {
	if d.cfgMgr == nil {
		return
	}
	snap := d.cfgMgr.Snapshot()
	tg := snap.Notifications.Telegram
	lang := config.NormalizeLanguage(snap.Language)
	targets := resolveGlobalTelegramAlertTarget(tg)

	var enabledLines []config.LineConfig
	for _, l := range snap.Lines {
		if l.Enabled {
			enabledLines = append(enabledLines, l)
		}
	}

	d.alertMu.Lock()
	if d.ctx != nil && d.ctx.Err() != nil {
		d.alertMu.Unlock()
		return
	}
	if grace > 0 {
		d.startupGraceUntil = d.now().Add(grace)
	}
	d.alertMu.Unlock()

	if len(targets) > 0 {
		d.dispatchHTMLTargets(targets, formatStartupMessage(lang, enabledLines))
	}
}

func (d *Dispatcher) now() time.Time {
	if d.nowFn != nil {
		return d.nowFn()
	}
	return time.Now()
}

func (d *Dispatcher) dispatchHTML(tg config.TelegramConfig, htmlText string) {
	if d.sendTelegramFn != nil {
		d.sendTelegramFn(tg, htmlText)
		return
	}
	go d.postTelegramHTML(tg, htmlText)
}

func (d *Dispatcher) dispatchHTMLTargets(targets []config.TelegramConfig, htmlText string) {
	for _, target := range targets {
		d.dispatchHTML(target, htmlText)
	}
}

func resolveGlobalTelegramAlertTarget(tg config.TelegramConfig) []config.TelegramConfig {
	if !tg.Enabled || !tg.DisconnectAlert {
		return nil
	}
	return config.ResolveLineTelegramTargets(tg, config.LineTelegramConfig{}, config.NotifyTargetGlobal)
}

func resolveLineAlertTargets(snap config.Config, lineID string, fallbackLine *config.LineConfig) []config.TelegramConfig {
	tg := snap.Notifications.Telegram
	if !tg.Enabled || !tg.DisconnectAlert {
		return nil
	}
	if lineID != "" {
		for _, l := range snap.Lines {
			if l.ID == lineID {
				return config.ResolveLineTelegramTargets(tg, l.Notifications.Telegram, l.Notifications.Telegram.AlertMode)
			}
		}
	}
	if fallbackLine != nil {
		return config.ResolveLineTelegramTargets(tg, fallbackLine.Notifications.Telegram, fallbackLine.Notifications.Telegram.AlertMode)
	}
	return config.ResolveLineTelegramTargets(tg, config.LineTelegramConfig{}, config.NotifyTargetGlobal)
}

func updateAlertIdentity(ls *lineAlertState, name, imsi, msisdn string) {
	if name != "" {
		ls.name = name
	}
	if imsi != "" {
		ls.imsi = imsi
	}
	if msisdn != "" {
		ls.msisdn = msisdn
	}
}

func formatAlertLineLabel(ls *lineAlertState) string {
	label := strings.TrimSpace(ls.name)
	if label == "" {
		label = "Line #" + ls.lineID
	}
	if ls.msisdn != "" {
		label += " (" + ls.msisdn + ")"
	}
	return label
}

func formatAlertStatus(phase supervisor.LinePhase, reasonCode string, tunnelDown bool) string {
	if tunnelDown {
		if reasonCode != "" && reasonCode != "ok" {
			return "DOWN · " + reasonCode
		}
		return "DOWN"
	}
	if reasonCode == "ims_reg_error" {
		return reasonCode
	}
	if phase != "" {
		return string(phase)
	}
	if reasonCode != "" {
		return reasonCode
	}
	return "UNKNOWN"
}

func formatAlertMessage(kind, lang string, ls *lineAlertState, downtime time.Duration) string {
	zh := lang == "zh-CN"
	lineLabel := html.EscapeString(formatAlertLineLabel(ls))
	imsi := html.EscapeString(ls.imsi)

	var b strings.Builder
	switch kind {
	case "recovery":
		if zh {
			fmt.Fprintf(&b, "✅ <b>VoWiFi 线路已恢复上线</b>\n<b>线路:</b> <code>%s</code>\n<b>状态:</b> <code>OK</code>\n<b>中断时长:</b> <code>%s</code>",
				lineLabel, html.EscapeString(downtime.Truncate(time.Second).String()))
		} else {
			fmt.Fprintf(&b, "✅ <b>VoWiFi Line Recovered</b>\n<b>Line:</b> <code>%s</code>\n<b>State:</b> <code>OK</code>\n<b>Downtime:</b> <code>%s</code>",
				lineLabel, html.EscapeString(downtime.Truncate(time.Second).String()))
		}
	case "repeat":
		statusLabel := formatAlertStatus(ls.currentPhase, ls.currentReasonCode, ls.lastFaultTunnelDown && ls.currentReasonCode == ls.lastFaultReasonCode)
		reason := strings.TrimSpace(ls.currentReasonText)
		if (ls.currentReasonCode == "" || ls.currentReasonCode == "tunnel_setup" || ls.currentReasonCode == "registering") && ls.lastFaultReason != "" {
			if reason != "" {
				reason = ls.lastFaultReason + " (" + reason + ")"
			} else {
				reason = ls.lastFaultReason
			}
			statusLabel = formatAlertStatus(ls.lastFaultPhase, ls.lastFaultReasonCode, ls.lastFaultTunnelDown)
		}
		if reason == "" {
			reason = ls.currentReasonCode
		}
		if reason == "" {
			reason = statusLabel
		}
		if zh {
			fmt.Fprintf(&b, "⏰ <b>VoWiFi 线路持续未恢复提醒</b>\n<b>线路:</b> <code>%s</code>\n<b>状态:</b> <code>%s</code>\n<b>已持续:</b> <code>%s</code>\n<b>原因:</b> %s",
				lineLabel, html.EscapeString(statusLabel), html.EscapeString(downtime.Truncate(time.Second).String()), html.EscapeString(reason))
		} else {
			fmt.Fprintf(&b, "⏰ <b>VoWiFi Line Still Unrecovered</b>\n<b>Line:</b> <code>%s</code>\n<b>State:</b> <code>%s</code>\n<b>Duration:</b> <code>%s</code>\n<b>Reason:</b> %s",
				lineLabel, html.EscapeString(statusLabel), html.EscapeString(downtime.Truncate(time.Second).String()), html.EscapeString(reason))
		}
	default: // "alert"
		statusLabel := formatAlertStatus(ls.lastFaultPhase, ls.lastFaultReasonCode, ls.lastFaultTunnelDown)
		if ls.lastFaultPhase == "" && ls.lastFaultReasonCode == "" {
			statusLabel = formatAlertStatus(ls.currentPhase, ls.currentReasonCode, false)
		}
		reason := strings.TrimSpace(ls.currentReasonText)
		if reason == "" {
			reason = strings.TrimSpace(ls.lastFaultReason)
		}
		if reason == "" {
			reason = ls.currentReasonCode
		}
		if reason == "" {
			reason = statusLabel
		}
		if zh {
			fmt.Fprintf(&b, "⚠️ <b>VoWiFi 线路断线/异常告警</b>\n<b>线路:</b> <code>%s</code>\n<b>状态:</b> <code>%s</code>\n<b>原因:</b> %s",
				lineLabel, html.EscapeString(statusLabel), html.EscapeString(reason))
		} else {
			fmt.Fprintf(&b, "⚠️ <b>VoWiFi Line Disconnect / Fault Alert</b>\n<b>Line:</b> <code>%s</code>\n<b>State:</b> <code>%s</code>\n<b>Reason:</b> %s",
				lineLabel, html.EscapeString(statusLabel), html.EscapeString(reason))
		}
	}
	if imsi != "" {
		fmt.Fprintf(&b, "\n<b>IMSI:</b> <code>%s</code>", imsi)
	}
	return b.String()
}

// ObserveLineStatus tracks per-line fault/offline incidents and dispatches immediate Telegram
// disconnect alerts, periodic unrecovered reminders, and recovery notifications.
func (d *Dispatcher) ObserveLineStatus(st supervisor.LineStatus) {
	if d.cfgMgr == nil {
		return
	}
	snap := d.cfgMgr.Snapshot()
	tg := snap.Notifications.Telegram
	lang := config.NormalizeLanguage(snap.Language)
	targets := resolveLineAlertTargets(snap, st.LineID, nil)
	alertsOn := len(targets) > 0

	name, imsi, msisdn := st.Name, st.IMSI, st.MSISDN
	if (name == "" || imsi == "" || msisdn == "") && st.LineID != "" {
		if l, ok := d.cfgMgr.GetLine(st.LineID); ok {
			if name == "" {
				name = l.Name
			}
			if imsi == "" {
				imsi = l.IMSI
			}
			if msisdn == "" {
				msisdn = l.MSISDN
			}
		}
	}

	var msgToSend string
	d.alertMu.Lock()
	if d.ctx != nil && d.ctx.Err() != nil {
		d.alertMu.Unlock()
		return
	}
	if d.lineAlerts == nil {
		d.lineAlerts = make(map[string]*lineAlertState)
	}
	now := d.now()

	if st.Phase == supervisor.PhaseStopped {
		delete(d.lineAlerts, st.LineID)
		d.alertMu.Unlock()
		return
	}

	ls := d.lineAlerts[st.LineID]
	if ls == nil {
		ls = &lineAlertState{lineID: st.LineID}
		d.lineAlerts[st.LineID] = ls
	}
	updateAlertIdentity(ls, name, imsi, msisdn)

	if st.Phase == supervisor.PhaseRegistered {
		shouldNotifyRecovery := ls.incidentActive && ls.alertSent
		var downtime time.Duration
		if shouldNotifyRecovery {
			downtime = max(time.Duration(0), now.Sub(ls.incidentStartedAt))
		}
		ls.online = true
		ls.incidentActive = false
		ls.alertSent = false
		ls.incidentStartedAt = time.Time{}
		ls.lastAlertAt = time.Time{}
		ls.currentPhase = st.Phase
		ls.currentReasonCode = ""
		ls.currentReasonText = ""
		ls.lastFaultPhase = ""
		ls.lastFaultReasonCode = ""
		ls.lastFaultReason = ""
		ls.lastFaultTunnelDown = false
		if shouldNotifyRecovery && alertsOn {
			msgToSend = formatAlertMessage("recovery", lang, ls, downtime)
		}
		d.alertMu.Unlock()
		if msgToSend != "" {
			d.dispatchHTMLTargets(targets, msgToSend)
		}
		return
	}

	isFault := st.Phase == supervisor.PhaseNoCard ||
		st.Phase == supervisor.PhasePINProblem ||
		st.Phase == supervisor.PhaseEPDGUnresolved ||
		st.Phase == supervisor.PhaseError ||
		st.ReasonCode == "ims_reg_error" ||
		(st.Tunnel.State == epdg.StateDown && st.ReasonCode != "" && st.ReasonCode != "stopped" && st.ReasonCode != "ok") ||
		ls.online

	if !ls.incidentActive && !isFault {
		ls.currentPhase = st.Phase
		ls.currentReasonCode = st.ReasonCode
		ls.currentReasonText = st.ReasonText
		d.alertMu.Unlock()
		return
	}

	ls.currentPhase = st.Phase
	ls.currentReasonCode = st.ReasonCode
	ls.currentReasonText = st.ReasonText
	if isFault {
		ls.lastFaultPhase = st.Phase
		ls.lastFaultReasonCode = st.ReasonCode
		ls.lastFaultReason = st.ReasonText
		ls.lastFaultTunnelDown = st.Tunnel.State == epdg.StateDown
	}
	ls.online = false

	if !ls.incidentActive {
		ls.incidentActive = true
		ls.incidentStartedAt = now
		if alertsOn && !d.inStartupGraceLocked(now) {
			ls.alertSent = true
			ls.lastAlertAt = now
			msgToSend = formatAlertMessage("alert", lang, ls, 0)
		}
	} else if !ls.alertSent {
		if alertsOn && !d.inStartupGraceLocked(now) {
			ls.alertSent = true
			ls.lastAlertAt = now
			msgToSend = formatAlertMessage("alert", lang, ls, 0)
		}
	} else if alertsOn && tg.AlertRepeatIntervalSec > 0 &&
		now.Sub(ls.lastAlertAt) >= time.Duration(tg.AlertRepeatIntervalSec)*time.Second {
		downtime := max(time.Duration(0), now.Sub(ls.incidentStartedAt))
		ls.lastAlertAt = now
		msgToSend = formatAlertMessage("repeat", lang, ls, downtime)
	}
	d.alertMu.Unlock()

	if msgToSend != "" {
		d.dispatchHTMLTargets(targets, msgToSend)
	}
}

// CheckPendingAlerts emits repeat reminders for static unrecovered incidents (such as an unplugged reader)
// and prunes alert state for deleted lines.
func (d *Dispatcher) CheckPendingAlerts() {
	if d.cfgMgr == nil {
		return
	}
	snap := d.cfgMgr.Snapshot()
	tg := snap.Notifications.Telegram
	lang := config.NormalizeLanguage(snap.Language)
	linesByID := make(map[string]config.LineConfig, len(snap.Lines))
	for _, l := range snap.Lines {
		linesByID[l.ID] = l
	}

	type pendingDispatch struct {
		targets []config.TelegramConfig
		msg     string
	}
	var pending []pendingDispatch
	d.alertMu.Lock()
	if d.ctx != nil && d.ctx.Err() != nil {
		d.alertMu.Unlock()
		return
	}
	now := d.now()
	inGrace := d.inStartupGraceLocked(now)
	repeatInterval := time.Duration(tg.AlertRepeatIntervalSec) * time.Second
	for id, ls := range d.lineAlerts {
		lineCfg, ok := linesByID[id]
		if !ok {
			delete(d.lineAlerts, id)
			continue
		}
		var targets []config.TelegramConfig
		if tg.Enabled && tg.DisconnectAlert {
			targets = config.ResolveLineTelegramTargets(tg, lineCfg.Notifications.Telegram, lineCfg.Notifications.Telegram.AlertMode)
		}
		if !ls.incidentActive || len(targets) == 0 || inGrace {
			continue
		}
		if !ls.alertSent {
			ls.alertSent = true
			ls.lastAlertAt = now
			pending = append(pending, pendingDispatch{
				targets: targets,
				msg:     formatAlertMessage("alert", lang, ls, 0),
			})
			continue
		}
		if tg.AlertRepeatIntervalSec > 0 && now.Sub(ls.lastAlertAt) >= repeatInterval {
			downtime := max(time.Duration(0), now.Sub(ls.incidentStartedAt))
			ls.lastAlertAt = now
			pending = append(pending, pendingDispatch{
				targets: targets,
				msg:     formatAlertMessage("repeat", lang, ls, downtime),
			})
		}
	}
	d.alertMu.Unlock()

	for _, item := range pending {
		d.dispatchHTMLTargets(item.targets, item.msg)
	}
}

// RunAlertMonitor periodically checks pending unrecovered line incidents until ctx is cancelled.
func (d *Dispatcher) RunAlertMonitor(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.CheckPendingAlerts()
		}
	}
}

// APISMSFailureAlert describes a failed SMS send attempt via the external Bearer-authenticated SMS API.
type APISMSFailureAlert struct {
	Line       *config.LineConfig
	IMSI       string
	To         string
	Body       string
	HTTPStatus int
	Reason     string
}

func truncateRunes(s string, maxRunes int) string {
	r := []rune(s)
	if len(r) <= maxRunes {
		return s
	}
	return string(r[:maxRunes]) + "..."
}

func formatAPISMSFailureMessage(lang string, info APISMSFailureAlert) string {
	zh := lang == "zh-CN"
	var b strings.Builder
	if zh {
		b.WriteString("❌ <b>VoWiFi API 短信发送失败告警</b>")
	} else {
		b.WriteString("❌ <b>VoWiFi API SMS Send Failed</b>")
	}

	if info.Line != nil {
		label := strings.TrimSpace(info.Line.Name)
		if label == "" {
			label = "Line #" + info.Line.ID
		}
		if info.Line.MSISDN != "" {
			label += " (" + info.Line.MSISDN + ")"
		}
		if zh {
			fmt.Fprintf(&b, "\n<b>线路:</b> <code>%s</code>", html.EscapeString(label))
		} else {
			fmt.Fprintf(&b, "\n<b>Line:</b> <code>%s</code>", html.EscapeString(label))
		}
	}

	imsi := strings.TrimSpace(info.IMSI)
	if imsi == "" && info.Line != nil {
		imsi = strings.TrimSpace(info.Line.IMSI)
	}
	if imsi != "" {
		fmt.Fprintf(&b, "\n<b>IMSI:</b> <code>%s</code>", html.EscapeString(imsi))
	}

	if to := strings.TrimSpace(info.To); to != "" {
		if zh {
			fmt.Fprintf(&b, "\n<b>目标号码:</b> <code>%s</code>", html.EscapeString(to))
		} else {
			fmt.Fprintf(&b, "\n<b>To:</b> <code>%s</code>", html.EscapeString(to))
		}
	}

	if info.HTTPStatus > 0 {
		if zh {
			fmt.Fprintf(&b, "\n<b>状态码:</b> <code>HTTP %d</code>", info.HTTPStatus)
		} else {
			fmt.Fprintf(&b, "\n<b>Status:</b> <code>HTTP %d</code>", info.HTTPStatus)
		}
	} else {
		if zh {
			b.WriteString("\n<b>阶段:</b> <code>短信中心回执拒绝 (RP-ERROR)</code>")
		} else {
			b.WriteString("\n<b>Stage:</b> <code>SMSC Submit Report (RP-ERROR)</code>")
		}
	}

	reason := strings.TrimSpace(info.Reason)
	if reason == "" {
		reason = "unknown error"
	}
	if zh {
		fmt.Fprintf(&b, "\n<b>原因:</b> %s", html.EscapeString(reason))
	} else {
		fmt.Fprintf(&b, "\n<b>Reason:</b> %s", html.EscapeString(reason))
	}

	if strings.TrimSpace(info.Body) != "" {
		preview := truncateRunes(info.Body, 200)
		if zh {
			fmt.Fprintf(&b, "\n<b>内容:</b> %s", html.EscapeString(preview))
		} else {
			fmt.Fprintf(&b, "\n<b>Content:</b> %s", html.EscapeString(preview))
		}
	}

	return b.String()
}

// NotifyAPISMSFailure sends a Telegram alert when an external SMS API request authenticated
// with a valid Bearer token fails, reusing the Telegram disconnect_alert toggle.
func (d *Dispatcher) NotifyAPISMSFailure(info APISMSFailureAlert) {
	if d == nil || d.cfgMgr == nil {
		return
	}
	snap := d.cfgMgr.Snapshot()
	tg := snap.Notifications.Telegram
	if !tg.Enabled || !tg.DisconnectAlert {
		return
	}
	var targets []config.TelegramConfig
	if info.Line != nil {
		targets = resolveLineAlertTargets(snap, info.Line.ID, info.Line)
	} else {
		targets = resolveGlobalTelegramAlertTarget(tg)
	}
	if len(targets) == 0 {
		return
	}
	lang := config.NormalizeLanguage(snap.Language)

	d.alertMu.Lock()
	cancelled := d.ctx != nil && d.ctx.Err() != nil
	d.alertMu.Unlock()
	if cancelled {
		return
	}

	d.dispatchHTMLTargets(targets, formatAPISMSFailureMessage(lang, info))
}

func (d *Dispatcher) NotifyIncomingSMS(line config.LineConfig, sender, body string) {
	if d.cfgMgr != nil && line.ID != "" {
		if fresh, ok := d.cfgMgr.GetLine(line.ID); ok {
			line = fresh
		}
	}
	nc := d.cfgMgr.Snapshot().Notifications
	if nc.Webhook.Enabled && nc.Webhook.IncomingSMS && nc.Webhook.URL != "" {
		go d.postWebhook(nc.Webhook.URL, nc.Webhook.Secret, map[string]any{
			"event":   "incoming_sms",
			"line_id": line.ID,
			"name":    line.Name,
			"imsi":    line.IMSI,
			"msisdn":  line.MSISDN,
			"from":    sender,
			"body":    body,
			"ts":      time.Now().UTC(),
		})
	}
	if nc.Telegram.Enabled && nc.Telegram.IncomingSMS {
		targets := config.ResolveLineTelegramTargets(nc.Telegram, line.Notifications.Telegram, line.Notifications.Telegram.PushMode)
		if len(targets) > 0 {
			lineTag := line.Name
			if line.MSISDN != "" {
				lineTag += " (" + line.MSISDN + ")"
			}
			text := fmt.Sprintf("📩 *New VoWiFi SMS*\n*Line:* `%s`\n*From:* `%s`\n\n%s", lineTag, sender, body)
			for _, target := range targets {
				go d.postTelegram(target, text)
			}
		}
	}
}

func (d *Dispatcher) NotifyIncomingCall(line config.LineConfig, caller string) {
	if d.cfgMgr != nil && line.ID != "" {
		if fresh, ok := d.cfgMgr.GetLine(line.ID); ok {
			line = fresh
		}
	}
	nc := d.cfgMgr.Snapshot().Notifications
	if nc.Webhook.Enabled && nc.Webhook.IncomingCall && nc.Webhook.URL != "" {
		go d.postWebhook(nc.Webhook.URL, nc.Webhook.Secret, map[string]any{
			"event":   "incoming_call",
			"line_id": line.ID,
			"name":    line.Name,
			"imsi":    line.IMSI,
			"msisdn":  line.MSISDN,
			"from":    caller,
			"ts":      time.Now().UTC(),
		})
	}
	if nc.Telegram.Enabled && nc.Telegram.IncomingCall {
		targets := config.ResolveLineTelegramTargets(nc.Telegram, line.Notifications.Telegram, line.Notifications.Telegram.PushMode)
		if len(targets) > 0 {
			lineTag := line.Name
			if line.MSISDN != "" {
				lineTag += " (" + line.MSISDN + ")"
			}
			text := fmt.Sprintf("📞 *Incoming VoWiFi Call*\n*Line:* `%s`\n*Caller:* `%s`", lineTag, caller)
			for _, target := range targets {
				go d.postTelegram(target, text)
			}
		}
	}
}

func (d *Dispatcher) postWebhook(url, secret string, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(raw))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(raw)
		req.Header.Set("X-VoWiFi-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	}
	resp, err := d.client.Do(req)
	if err != nil {
		d.logger.Warn("webhook push failed", slog.String("err", err.Error()))
		return
	}
	_ = resp.Body.Close()
}

func (d *Dispatcher) postTelegram(tg config.TelegramConfig, text string) {
	d.postTelegramMessage(tg, text, "Markdown")
}

func (d *Dispatcher) postTelegramHTML(tg config.TelegramConfig, htmlText string) {
	d.postTelegramMessage(tg, htmlText, "HTML")
}

func (d *Dispatcher) postTelegramMessage(tg config.TelegramConfig, text, parseMode string) {
	endpoint, err := telegramSendURL(tg.APIURL, tg.BotToken)
	if err != nil {
		d.logger.Warn("telegram push failed", slog.String("err", err.Error()))
		return
	}
	raw, _ := json.Marshal(map[string]any{
		"chat_id":    tg.ChatID,
		"text":       text,
		"parse_mode": parseMode,
	})
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		d.logger.Warn("telegram push failed", slog.String("err", redactTelegramSecret(err.Error(), tg.BotToken)))
		return
	}
	req.Header.Set("Content-Type", "application/json")

	client, closeClient := d.telegramClient(tg.Proxy)
	if closeClient != nil {
		defer closeClient()
	}
	resp, err := client.Do(req)
	if err != nil {
		d.logger.Warn("telegram push failed", slog.String("err", redactTelegramSecret(err.Error(), tg.BotToken)))
		return
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		d.logger.Warn("telegram push rejected", slog.Int("status", resp.StatusCode))
	}
}

func (d *Dispatcher) telegramClient(proxyCfg config.SOCKS5Config) (*http.Client, func()) {
	if !proxyCfg.Enabled {
		return d.client, nil
	}
	config.NormalizeSOCKS5(&proxyCfg)
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch network {
			case "tcp", "tcp4", "tcp6":
			default:
				return nil, fmt.Errorf("telegram proxy: unsupported network %q", network)
			}
			return socks5.DialTCP(ctx, socks5.FromConfig(proxyCfg), addr)
		},
		TLSHandshakeTimeout:   8 * time.Second,
		ResponseHeaderTimeout: 8 * time.Second,
		IdleConnTimeout:       30 * time.Second,
	}
	return &http.Client{Timeout: 8 * time.Second, Transport: tr}, tr.CloseIdleConnections
}

func telegramSendURL(apiURL, token string) (string, error) {
	token = strings.TrimSpace(token)
	if token == "" {
		return "", fmt.Errorf("telegram bot token is empty")
	}
	if err := config.ValidateTelegramAPIURL(apiURL); err != nil {
		return "", err
	}
	base := strings.TrimSpace(apiURL)
	if base == "" {
		base = config.DefaultTelegramAPIURL
	}
	u, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	u.Path = strings.TrimRight(u.Path, "/") + "/bot" + url.PathEscape(token) + "/sendMessage"
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

func redactTelegramSecret(message, token string) string {
	if token == "" {
		return message
	}
	return strings.ReplaceAll(message, token, "[redacted]")
}
