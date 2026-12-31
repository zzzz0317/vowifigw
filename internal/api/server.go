package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/zzzz0317/vowifigw/internal/auth"
	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/socks5"
	"github.com/zzzz0317/vowifigw/internal/hal/esim"
	halmgr "github.com/zzzz0317/vowifigw/internal/hal/manager"
	"github.com/zzzz0317/vowifigw/internal/ims"
	"github.com/zzzz0317/vowifigw/internal/logging"
	"github.com/zzzz0317/vowifigw/internal/notify"
	"github.com/zzzz0317/vowifigw/internal/sipserver"
	"github.com/zzzz0317/vowifigw/internal/store"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
	"github.com/zzzz0317/vowifigw/internal/webui"
)

// Server exposes the management REST API, real-time WebSocket event stream, browser softphone audio WS, and embedded WebUI.
type Server struct {
	cfgMgr   *config.Manager
	halMgr   *halmgr.Manager
	supMgr   *supervisor.Manager
	imsCoord *ims.Coordinator
	sipSrv   *sipserver.Server
	esimSvc  *esim.Service
	db       *store.Store
	logHub   *logging.Hub
	logger   *slog.Logger
	authMgr   *auth.Manager
	pushDisp  *notify.Dispatcher
	smsSendFn func(ctx context.Context, lineID, to, body string) (store.MessageRecord, error)
	mux       *http.ServeMux

	wsMu       sync.Mutex
	wsClients  map[*websocket.Conn]struct{}
	wsSessions map[*websocket.Conn]string
}

func NewServer(
	cfgMgr *config.Manager,
	halMgr *halmgr.Manager,
	supMgr *supervisor.Manager,
	imsCoord *ims.Coordinator,
	sipSrv *sipserver.Server,
	esimSvc *esim.Service,
	db *store.Store,
	logHub *logging.Hub,
	authMgr *auth.Manager,
) *Server {
	s := &Server{
		cfgMgr:     cfgMgr,
		halMgr:     halMgr,
		supMgr:     supMgr,
		imsCoord:   imsCoord,
		sipSrv:     sipSrv,
		esimSvc:    esimSvc,
		db:         db,
		logHub:     logHub,
		logger:     logHub.WithModule("api.http"),
		authMgr:    authMgr,
		mux:        http.NewServeMux(),
		wsClients:  make(map[*websocket.Conn]struct{}),
		wsSessions: make(map[*websocket.Conn]string),
	}
	if sipSrv != nil {
		sipSrv.SetBrowserRingCallback(func(callID, lineID, caller string) {
			s.BroadcastJSON(map[string]any{
				"type":    "incoming_call",
				"call_id": callID,
				"line_id": lineID,
				"caller":  caller,
			})
		})
		sipSrv.SetActiveCallsCallback(func(active []sipserver.ActiveCallSnapshot) {
			s.BroadcastJSON(map[string]any{
				"type":         "active_calls",
				"active_calls": active,
			})
		})
	}
	s.registerRoutes()

	if halMgr != nil {
		halMgr.OnEvent(func(ev halmgr.Event) {
			s.BroadcastJSON(map[string]any{
				"type":  "hal_event",
				"event": ev,
				"cards": halMgr.Cards(),
			})
		})
	}
	if supMgr != nil {
		supMgr.OnLineStatus(func(st supervisor.LineStatus) {
			s.BroadcastJSON(map[string]any{
				"type":   "line_status",
				"status": st,
			})
		})
	}
	return s
}

// SetNotifier attaches the notification dispatcher used for authenticated API failure alerts.
func (s *Server) SetNotifier(d *notify.Dispatcher) {
	s.pushDisp = d
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("GET /api/auth/session", s.handleSession)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	s.mux.HandleFunc("POST /api/auth/credentials", s.handleChangeCredentials)
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("GET /api/readers", s.handleListReaders)
	s.mux.HandleFunc("POST /api/readers/scan", s.handleScanReaders)
	s.mux.HandleFunc("POST /api/readers/verify-pin", s.handleVerifyPIN)

	s.mux.HandleFunc("GET /api/lines", s.handleListLines)
	s.mux.HandleFunc("POST /api/lines", s.handleUpsertLine)
	s.mux.HandleFunc("DELETE /api/lines/{id}", s.handleDeleteLine)
	s.mux.HandleFunc("POST /api/lines/{id}/start", s.handleStartLine)
	s.mux.HandleFunc("POST /api/lines/{id}/stop", s.handleStopLine)

	// SMS, Calls, Settings, and eSIM endpoints
	s.mux.HandleFunc("GET /api/messages/threads", s.handleListThreads)
	s.mux.HandleFunc("GET /api/lines/{id}/messages", s.handleListMessages)
	s.mux.HandleFunc("POST /api/lines/{id}/sms/send", s.handleSendSMS)
	s.mux.HandleFunc("GET /api/calls", s.handleListCalls)
	s.mux.HandleFunc("GET /api/settings", s.handleGetSettings)
	s.mux.HandleFunc("PUT /api/settings", s.handleUpdateSettings)
	s.mux.HandleFunc("POST /api/proxy/test", s.handleTestProxy)
	s.mux.HandleFunc("POST /api/smtp/test", s.handleTestSMTP)
	s.mux.HandleFunc("GET /api/esim/status", s.handleESIMStatus)
	s.mux.HandleFunc("GET /api/esim/ses", s.handleESIMDiscoverSEs)
	s.mux.HandleFunc("POST /api/esim/exec", s.handleESIMExec)

	s.mux.HandleFunc("GET /api/logs", s.handleQueryLogs)
	s.mux.HandleFunc("/api/sms/send", s.handleExternalSendSMS)
	s.mux.HandleFunc("GET /api/rss", s.handleRSS)
	s.mux.HandleFunc("GET /api/rss.xml", s.handleRSS)
	s.mux.HandleFunc("GET /ws", s.handleWebSocket)
	s.mux.HandleFunc("GET /ws/phone", s.handleSoftphoneWS)
	s.mux.Handle("/", webui.Handler())
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"ts":       time.Now().UTC(),
		"language": s.currentLanguage(),
	})
}

// currentLanguage returns the normalized, configured console/API language.
func (s *Server) currentLanguage() string {
	if s.cfgMgr == nil {
		return config.DefaultLanguage
	}
	return config.NormalizeLanguage(s.cfgMgr.Snapshot().Language)
}

func (s *Server) handleListReaders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"cards": s.halMgr.Cards(),
	})
}

func (s *Server) handleScanReaders(w http.ResponseWriter, r *http.Request) {
	cards, err := s.halMgr.ScanOnce(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"cards": cards})
}

func (s *Server) handleVerifyPIN(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ReaderID string `json:"reader_id"`
		PIN      string `json:"pin"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}
	card, err := s.halMgr.ProbeWithPIN(r.Context(), req.ReaderID, req.PIN)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error(), "card": card})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "card": card})
}

func (s *Server) handleListLines(w http.ResponseWriter, _ *http.Request) {
	snap := s.cfgMgr.Snapshot()
	statuses := s.supMgr.ListStatuses()
	stMap := make(map[string]supervisor.LineStatus, len(statuses))
	for _, st := range statuses {
		stMap[st.LineID] = st
	}

	type lineView struct {
		config.LineConfig
		Status supervisor.LineStatus `json:"status"`
	}
	out := make([]lineView, 0, len(snap.Lines))
	for _, l := range snap.Lines {
		out = append(out, lineView{
			LineConfig: l,
			Status:     stMap[l.ID],
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": out})
}

func (s *Server) handleUpsertLine(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	var body struct {
		config.LineConfig
		PIN                 string `json:"pin"`
		AutoStart           bool   `json:"auto_start"`
		SOCKS5Password      string `json:"socks5_password"`
		ClearSOCKS5Password bool   `json:"clear_socks5_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	line := body.LineConfig
	if body.PIN != "" {
		line.PIN = body.PIN
	}
	line.SOCKS5.ClearPassword = body.ClearSOCKS5Password
	if body.SOCKS5Password != "" && !body.ClearSOCKS5Password {
		line.SOCKS5.Password = body.SOCKS5Password
	}
	saved, err := s.cfgMgr.UpsertLine(line)
	if err != nil {
		if errors.Is(err, config.ErrInvalidLineIdentity) {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Cannot create or save line configuration without a valid SIM card (ICCID and IMSI cannot be empty)",
				"未读取到有效的 SIM 卡信息（ICCID 和 IMSI 不能为空），无法创建或保存配置",
			))
			return
		}
		if errors.Is(err, config.ErrInvalidSIPAccount) {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if errors.Is(err, config.ErrInvalidSMTPRecipient) {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Invalid SMTP recipient email address",
				"线路 SMTP 收件人邮箱地址格式无效",
			))
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !saved.Enabled {
		if s.supMgr != nil {
			_ = s.supMgr.StopLine(saved.ID)
		}
	} else if body.AutoStart {
		if s.supMgr != nil {
			_ = s.supMgr.StartLine(saved.ID)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "line": saved})
}

func (s *Server) handleDeleteLine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_ = s.supMgr.StopLine(id)
	s.cfgMgr.DeleteLine(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStartLine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, found, err := s.cfgMgr.SetLineEnabled(id, true)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("line %s not found", id))
		return
	}
	if s.supMgr != nil {
		if err := s.supMgr.StartLine(id); err != nil {
			writeErr(w, http.StatusNotFound, err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleStopLine(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	_, found, err := s.cfgMgr.SetLineEnabled(id, false)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, fmt.Sprintf("line %s not found", id))
		return
	}
	if s.supMgr != nil {
		_ = s.supMgr.StopLine(id)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListThreads(w http.ResponseWriter, r *http.Request) {
	lineID := r.URL.Query().Get("line_id")
	threads, err := s.db.ListThreads(r.Context(), lineID)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"threads": threads})
}

func (s *Server) handleListMessages(w http.ResponseWriter, r *http.Request) {
	lineID := r.PathValue("id")
	peer := r.URL.Query().Get("peer")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	marked, err := s.db.MarkThreadRead(r.Context(), lineID, peer)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	msgs, err := s.db.ListMessages(r.Context(), lineID, peer, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if marked > 0 {
		s.BroadcastJSON(map[string]any{
			"type":    "sms_read",
			"line_id": lineID,
			"peer":    peer,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"messages":    msgs,
		"marked_read": marked,
	})
}

func (s *Server) handleSendSMS(w http.ResponseWriter, r *http.Request) {
	lineID := r.PathValue("id")
	var req struct {
		To   string `json:"to"`
		Body string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json")
		return
	}
	if s.imsCoord == nil {
		writeErr(w, http.StatusServiceUnavailable, "IMS coordinator unavailable")
		return
	}
	rec, err := s.imsCoord.SendSMS(r.Context(), lineID, req.To, req.Body)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": err.Error(), "message": rec})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": rec})
}

func (s *Server) handleListCalls(w http.ResponseWriter, r *http.Request) {
	lineID := r.URL.Query().Get("line_id")
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	calls, err := s.db.ListCalls(r.Context(), lineID, limit)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	active := []sipserver.ActiveCallSnapshot{}
	if s.sipSrv != nil {
		active = s.sipSrv.ActiveCalls()
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"calls":        calls,
		"active_calls": active,
	})
}

func (s *Server) handleGetSettings(w http.ResponseWriter, _ *http.Request) {
	snap := s.cfgMgr.Snapshot()
	snap.Lines = nil
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":      snap,
		"detected_ipv4": config.DetectPrimaryLANIPv4(),
	})
}

type socks5UpdatePayload struct {
	Enabled       bool   `json:"enabled"`
	Address       string `json:"address"`
	Username      string `json:"username"`
	Password      string `json:"password"`
	ClearPassword bool   `json:"clear_password"`
	RemoteDNS     string `json:"remote_dns"`
	IPFamily      string `json:"ip_family"`
}

type telegramSettingsPayload struct {
	Enabled                bool                 `json:"enabled"`
	BotToken               string               `json:"bot_token"`
	ClearToken             bool                 `json:"clear_token"`
	ChatID                 string               `json:"chat_id"`
	APIURL                 string               `json:"api_url"`
	IncomingSMS            bool                 `json:"incoming_sms"`
	IncomingCall           bool                 `json:"incoming_call"`
	DisconnectAlert        *bool                `json:"disconnect_alert"`
	AlertRepeatIntervalSec *int                 `json:"alert_repeat_interval_sec"`
	AlertNoiseMode         *string              `json:"alert_noise_mode"`
	AlertNoiseGraceSec     *int                 `json:"alert_noise_grace_sec"`
	AlertNoiseSilent       *bool                `json:"alert_noise_silent"`
	Proxy                  *socks5UpdatePayload `json:"proxy"`
	ClearProxyPassword     bool                 `json:"clear_proxy_password"`
}

type smsAPISettingsPayload struct {
	Enabled *bool   `json:"enabled"`
	Token   *string `json:"token"`
}

type rssSettingsPayload struct {
	Enabled *bool   `json:"enabled"`
	Token   *string `json:"token"`
	SMS     *bool   `json:"sms"`
	Calls   *bool   `json:"calls"`
	Status  *bool   `json:"status"`
}

type webhookSettingsPayload struct {
	Enabled      *bool   `json:"enabled"`
	URL          *string `json:"url"`
	Secret       *string `json:"secret"`
	ClearSecret  bool    `json:"clear_secret"`
	IncomingSMS  *bool   `json:"incoming_sms"`
	IncomingCall *bool   `json:"incoming_call"`
}

type smtpSettingsPayload struct {
	Enabled                *bool                `json:"enabled"`
	Host                   *string              `json:"host"`
	Port                   *int                 `json:"port"`
	Encryption             *string              `json:"encryption"`
	Username               *string              `json:"username"`
	Password               *string              `json:"password"`
	ClearPassword          bool                 `json:"clear_password"`
	From                   *string              `json:"from"`
	To                     *string              `json:"to"`
	IncomingSMS            *bool                `json:"incoming_sms"`
	IncomingCall           *bool                `json:"incoming_call"`
	DisconnectAlert        *bool                `json:"disconnect_alert"`
	AlertRepeatIntervalSec *int                 `json:"alert_repeat_interval_sec"`
	AlertNoiseMode         *string              `json:"alert_noise_mode"`
	AlertNoiseGraceSec     *int                 `json:"alert_noise_grace_sec"`
	Proxy                  *socks5UpdatePayload `json:"proxy"`
	ClearProxyPassword     bool                 `json:"clear_proxy_password"`
}

type notificationsSettingsPayload struct {
	Webhook  *webhookSettingsPayload  `json:"webhook"`
	SMSAPI   *smsAPISettingsPayload   `json:"sms_api"`
	RSS      *rssSettingsPayload      `json:"rss"`
	Telegram *telegramSettingsPayload `json:"telegram"`
	SMTP     *smtpSettingsPayload     `json:"smtp"`
}

func (s *Server) handleUpdateSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 65536)
	var body struct {
		SIP           *config.SIPGlobalConfig       `json:"sip"`
		EPDGSOCKS5    *socks5UpdatePayload          `json:"epdg_socks5"`
		Notifications *notificationsSettingsPayload `json:"notifications"`
		Logging       *config.LoggingConfig         `json:"logging"`
		AdvertiseAddr *string                       `json:"advertise_address"`
		Language      *string                       `json:"language"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if body.Notifications != nil && body.Notifications.SMSAPI != nil {
		cur := s.cfgMgr.Snapshot().Notifications.SMSAPI
		nextEnabled := cur.Enabled
		if body.Notifications.SMSAPI.Enabled != nil {
			nextEnabled = *body.Notifications.SMSAPI.Enabled
		}
		nextToken := strings.TrimSpace(cur.Token)
		if body.Notifications.SMSAPI.Token != nil {
			nextToken = strings.TrimSpace(*body.Notifications.SMSAPI.Token)
		}
		if err := config.ValidateRSSToken(nextToken); err != nil {
			writeErr(w, http.StatusBadRequest, s.tr(
				"API Token cannot contain whitespace or control characters (max 256 chars)",
				"API Token 不能包含空白或控制字符（最长 256 个字符）",
			))
			return
		}
		if nextEnabled && nextToken == "" {
			writeErr(w, http.StatusBadRequest, s.tr(
				"API Token cannot be empty when SMS Send API is enabled",
				"启用 API 发送短信时 API Token 不能为空",
			))
			return
		}
	}
	if body.Notifications != nil && body.Notifications.RSS != nil {
		cur := s.cfgMgr.Snapshot().Notifications.RSS
		nextEnabled := cur.Enabled
		if body.Notifications.RSS.Enabled != nil {
			nextEnabled = *body.Notifications.RSS.Enabled
		}
		nextToken := strings.TrimSpace(cur.Token)
		if body.Notifications.RSS.Token != nil {
			nextToken = strings.TrimSpace(*body.Notifications.RSS.Token)
		}
		if err := config.ValidateRSSToken(nextToken); err != nil {
			writeErr(w, http.StatusBadRequest, s.tr(
				"RSS token cannot contain whitespace or control characters (max 256 chars)",
				"订阅Token不能包含空白或控制字符（最长 256 个字符）",
			))
			return
		}
		if nextEnabled && nextToken == "" {
			writeErr(w, http.StatusBadRequest, s.tr(
				"RSS subscription token cannot be empty when RSS is enabled",
				"启用 RSS 订阅时订阅Token不能为空",
			))
			return
		}
	}
	if body.Notifications != nil && body.Notifications.Telegram != nil {
		if err := config.ValidateTelegramAPIURL(body.Notifications.Telegram.APIURL); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if body.Notifications.Telegram.AlertRepeatIntervalSec != nil && *body.Notifications.Telegram.AlertRepeatIntervalSec < 0 {
			writeErr(w, http.StatusBadRequest, s.tr(
				"alert_repeat_interval_sec must be 0 or greater",
				"持续未恢复告警间隔时间不能小于 0",
			))
			return
		}
		if body.Notifications.Telegram.AlertNoiseMode != nil && !config.IsSupportedAlertNoiseMode(*body.Notifications.Telegram.AlertNoiseMode) {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Unsupported Telegram alert noise-reduction mode",
				"不支持的 Telegram 告警降噪模式",
			))
			return
		}
		if body.Notifications.Telegram.AlertNoiseGraceSec != nil && *body.Notifications.Telegram.AlertNoiseGraceSec < config.MinAlertNoiseGraceSec {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Telegram alert_noise_grace_sec must be at least 1 second",
				"Telegram 降噪宽容时间不能小于 1 秒",
			))
			return
		}
	}
	if body.Notifications != nil && body.Notifications.SMTP != nil {
		p := body.Notifications.SMTP
		cur := s.cfgMgr.Snapshot().Notifications.SMTP
		nextEnabled := cur.Enabled
		if p.Enabled != nil {
			nextEnabled = *p.Enabled
		}
		nextHost := strings.TrimSpace(cur.Host)
		if p.Host != nil {
			nextHost = strings.TrimSpace(*p.Host)
		}
		nextPort := cur.Port
		if p.Port != nil {
			if *p.Port < 1 || *p.Port > 65535 {
				writeErr(w, http.StatusBadRequest, s.tr(
					"SMTP port must be between 1 and 65535",
					"SMTP 端口必须在 1 到 65535 之间",
				))
				return
			}
			nextPort = *p.Port
		}
		_ = nextPort
		if p.Encryption != nil && !config.IsSupportedSMTPEncryption(*p.Encryption) {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Unsupported SMTP encryption mode",
				"不支持的 SMTP 加密模式",
			))
			return
		}
		nextUser := strings.TrimSpace(cur.Username)
		if p.Username != nil {
			nextUser = strings.TrimSpace(*p.Username)
		}
		nextFrom := strings.TrimSpace(cur.From)
		if p.From != nil {
			nextFrom = strings.TrimSpace(*p.From)
		}
		nextTo := strings.TrimSpace(cur.To)
		if p.To != nil {
			nextTo = strings.TrimSpace(*p.To)
		}
		if p.AlertRepeatIntervalSec != nil && *p.AlertRepeatIntervalSec < 0 {
			writeErr(w, http.StatusBadRequest, s.tr(
				"SMTP alert_repeat_interval_sec must be 0 or greater",
				"SMTP 持续未恢复告警间隔时间不能小于 0",
			))
			return
		}
		if p.AlertNoiseMode != nil && !config.IsSupportedAlertNoiseMode(*p.AlertNoiseMode) {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Unsupported SMTP alert noise-reduction mode",
				"不支持的 SMTP 告警降噪模式",
			))
			return
		}
		if p.AlertNoiseGraceSec != nil && *p.AlertNoiseGraceSec < config.MinAlertNoiseGraceSec {
			writeErr(w, http.StatusBadRequest, s.tr(
				"SMTP alert_noise_grace_sec must be at least 1 second",
				"SMTP 降噪宽容时间不能小于 1 秒",
			))
			return
		}
		if err := config.ValidateSMTPHost(nextHost); err != nil {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Invalid SMTP server host: "+err.Error(),
				"SMTP 服务器地址格式无效: "+err.Error(),
			))
			return
		}
		if err := config.ValidateSMTPFromField(nextFrom); err != nil {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Invalid SMTP sender email address",
				"SMTP 发件人邮箱地址格式无效",
			))
			return
		}
		if _, err := config.ParseSMTPRecipients(nextTo); err != nil {
			writeErr(w, http.StatusBadRequest, s.tr(
				"Invalid SMTP default recipient email address",
				"SMTP 默认收件人邮箱地址格式无效",
			))
			return
		}
		if nextEnabled {
			if nextHost == "" {
				writeErr(w, http.StatusBadRequest, s.tr(
					"SMTP server host cannot be empty when SMTP is enabled",
					"启用 SMTP 邮件推送时服务器地址不能为空",
				))
				return
			}
			if _, err := config.ParseSMTPFrom(nextFrom, nextUser); err != nil {
				writeErr(w, http.StatusBadRequest, s.tr(
					"Valid sender address (From) or email Username is required when SMTP is enabled",
					"启用 SMTP 邮件推送时必须填写有效的发件人地址（From）或邮箱格式用户名",
				))
				return
			}
		}
	}
	if body.Language != nil && !config.IsSupportedLanguage(*body.Language) {
		writeErr(w, http.StatusBadRequest, s.tr(
			"unsupported language; supported values are \"en\" and \"zh-CN\"",
			"不支持的语言；仅支持 \"en\" 和 \"zh-CN\"",
		))
		return
	}
	s.cfgMgr.UpdateGlobal(func(c *config.Config) {
		if body.Language != nil {
			c.Language = *body.Language
		}
		if body.SIP != nil {
			c.SIP = *body.SIP
		}
		if body.EPDGSOCKS5 != nil {
			p := body.EPDGSOCKS5
			c.EPDG.SOCKS5.Enabled = p.Enabled
			c.EPDG.SOCKS5.Address = p.Address
			c.EPDG.SOCKS5.Username = p.Username
			c.EPDG.SOCKS5.RemoteDNS = p.RemoteDNS
			c.EPDG.SOCKS5.IPFamily = p.IPFamily
			c.EPDG.SOCKS5.ClearPassword = p.ClearPassword
			if p.ClearPassword || (strings.TrimSpace(p.Username) == "" && p.Password == "") {
				c.EPDG.SOCKS5.Password = ""
			} else if p.Password != "" {
				c.EPDG.SOCKS5.Password = p.Password
			}
			config.NormalizeSOCKS5(&c.EPDG.SOCKS5)
			c.EPDG.SOCKS5.ClearPassword = false
		}
		if body.Notifications != nil {
			n := c.Notifications
			if p := body.Notifications.Webhook; p != nil {
				wh := c.Notifications.Webhook
				if p.Enabled != nil {
					wh.Enabled = *p.Enabled
				}
				if p.URL != nil {
					wh.URL = *p.URL
				}
				if p.ClearSecret {
					wh.Secret = ""
				} else if p.Secret != nil {
					wh.Secret = strings.TrimSpace(*p.Secret)
				}
				if p.IncomingSMS != nil {
					wh.IncomingSMS = *p.IncomingSMS
				}
				if p.IncomingCall != nil {
					wh.IncomingCall = *p.IncomingCall
				}
				wh.ClearSecret = false
				n.Webhook = wh
			}
			if p := body.Notifications.SMSAPI; p != nil {
				if p.Enabled != nil {
					n.SMSAPI.Enabled = *p.Enabled
				}
				if p.Token != nil {
					n.SMSAPI.Token = strings.TrimSpace(*p.Token)
				}
			}
			if p := body.Notifications.RSS; p != nil {
				if p.Enabled != nil {
					n.RSS.Enabled = *p.Enabled
				}
				if p.Token != nil {
					n.RSS.Token = strings.TrimSpace(*p.Token)
				}
				if p.SMS != nil {
					n.RSS.SMS = *p.SMS
				}
				if p.Calls != nil {
					n.RSS.Calls = *p.Calls
				}
				if p.Status != nil {
					n.RSS.Status = *p.Status
				}
			}
			if p := body.Notifications.Telegram; p != nil {
				tg := c.Notifications.Telegram
				tg.Enabled = p.Enabled
				tg.ChatID = p.ChatID
				tg.APIURL = p.APIURL
				tg.IncomingSMS = p.IncomingSMS
				tg.IncomingCall = p.IncomingCall
				if p.DisconnectAlert != nil {
					tg.DisconnectAlert = *p.DisconnectAlert
				}
				if p.AlertRepeatIntervalSec != nil {
					tg.AlertRepeatIntervalSec = *p.AlertRepeatIntervalSec
				}
				if p.AlertNoiseMode != nil {
					tg.AlertNoiseMode = config.NormalizeAlertNoiseMode(*p.AlertNoiseMode)
				}
				if p.AlertNoiseGraceSec != nil {
					tg.AlertNoiseGraceSec = *p.AlertNoiseGraceSec
				}
				if p.AlertNoiseSilent != nil {
					tg.AlertNoiseSilent = *p.AlertNoiseSilent
				}
				if p.ClearToken {
					tg.BotToken = ""
				} else if p.BotToken != "" {
					tg.BotToken = p.BotToken
				}
				if p.Proxy != nil {
					proxy := config.SOCKS5Config{
						Enabled:       p.Proxy.Enabled,
						Address:       p.Proxy.Address,
						Username:      p.Proxy.Username,
						Password:      p.Proxy.Password,
						RemoteDNS:     p.Proxy.RemoteDNS,
						IPFamily:      p.Proxy.IPFamily,
						ClearPassword: p.ClearProxyPassword || p.Proxy.ClearPassword,
					}
					config.NormalizeSOCKS5(&proxy)
					if proxy.ClearPassword || (strings.TrimSpace(proxy.Username) == "" && proxy.Password == "") {
						proxy.Password = ""
					} else if proxy.Password == "" {
						proxy.Password = tg.Proxy.Password
					}
					proxy.ClearPassword = false
					config.NormalizeSOCKS5(&proxy)
					tg.Proxy = proxy
				} else if p.ClearProxyPassword {
					tg.Proxy.Password = ""
					config.NormalizeSOCKS5(&tg.Proxy)
				}
				n.Telegram = tg
			}
			if p := body.Notifications.SMTP; p != nil {
				sm := c.Notifications.SMTP
				if p.Enabled != nil {
					sm.Enabled = *p.Enabled
				}
				if p.Host != nil {
					sm.Host = strings.TrimSpace(*p.Host)
				}
				if p.Port != nil {
					sm.Port = *p.Port
				}
				if p.Encryption != nil {
					sm.Encryption = config.NormalizeSMTPEncryption(*p.Encryption)
				}
				if p.Username != nil {
					sm.Username = strings.TrimSpace(*p.Username)
				}
				if p.ClearPassword {
					sm.Password = ""
				} else if p.Password != nil && *p.Password != "" {
					sm.Password = *p.Password
				}
				if p.From != nil {
					sm.From = strings.TrimSpace(*p.From)
				}
				if p.To != nil {
					sm.To = strings.TrimSpace(*p.To)
				}
				if p.IncomingSMS != nil {
					sm.IncomingSMS = *p.IncomingSMS
				}
				if p.IncomingCall != nil {
					sm.IncomingCall = *p.IncomingCall
				}
				if p.DisconnectAlert != nil {
					sm.DisconnectAlert = *p.DisconnectAlert
				}
				if p.AlertRepeatIntervalSec != nil {
					sm.AlertRepeatIntervalSec = *p.AlertRepeatIntervalSec
				}
				if p.AlertNoiseMode != nil {
					sm.AlertNoiseMode = config.NormalizeAlertNoiseMode(*p.AlertNoiseMode)
				}
				if p.AlertNoiseGraceSec != nil {
					sm.AlertNoiseGraceSec = *p.AlertNoiseGraceSec
				}
				if p.Proxy != nil {
					proxy := config.SOCKS5Config{
						Enabled:       p.Proxy.Enabled,
						Address:       p.Proxy.Address,
						Username:      p.Proxy.Username,
						Password:      p.Proxy.Password,
						RemoteDNS:     p.Proxy.RemoteDNS,
						IPFamily:      p.Proxy.IPFamily,
						ClearPassword: p.ClearProxyPassword || p.Proxy.ClearPassword,
					}
					config.NormalizeSOCKS5(&proxy)
					if proxy.ClearPassword || (strings.TrimSpace(proxy.Username) == "" && proxy.Password == "") {
						proxy.Password = ""
					} else if proxy.Password == "" {
						proxy.Password = sm.Proxy.Password
					}
					proxy.ClearPassword = false
					config.NormalizeSOCKS5(&proxy)
					sm.Proxy = proxy
				} else if p.ClearProxyPassword {
					sm.Proxy.Password = ""
					config.NormalizeSOCKS5(&sm.Proxy)
				}
				sm.ClearPassword = false
				n.SMTP = sm
			}
			c.Notifications = n
		}
		if body.Logging != nil {
			c.Logging = *body.Logging
			s.logHub.SetLevel(c.Logging.Level)
			s.logger.Info("updated runtime log level", slog.String("level", c.Logging.Level))
		}
		if body.AdvertiseAddr != nil {
			c.Server.AdvertiseAddress = *body.AdvertiseAddr
		}
	})
	_ = s.cfgMgr.Save()
	s.handleGetSettings(w, r)
}

func (s *Server) handleTestProxy(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	var req struct {
		Scope         string `json:"scope"`   // "global" | "line"
		LineID        string `json:"line_id"` // optional when scope == "line"
		Address       string `json:"address"`
		Username      string `json:"username"`
		Password      string `json:"password"`
		ClearPassword bool   `json:"clear_password"`
		RemoteDNS     string `json:"remote_dns"`
		IPFamily      string `json:"ip_family"`
		TargetHost    string `json:"target_host"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}

	s5 := config.SOCKS5Config{
		Enabled:       true,
		Address:       req.Address,
		Username:      req.Username,
		Password:      req.Password,
		ClearPassword: req.ClearPassword,
		RemoteDNS:     req.RemoteDNS,
		IPFamily:      req.IPFamily,
	}
	config.NormalizeSOCKS5(&s5)

	// Anti-exfiltration: only reuse a stored SOCKS5 password when the caller left password blank
	// AND both normalized proxy address and username match the persisted record.
	if s5.Password == "" && !req.ClearPassword && s5.Username != "" && s.cfgMgr != nil {
		switch req.Scope {
		case "global":
			saved := s.cfgMgr.Snapshot().EPDG.SOCKS5
			config.NormalizeSOCKS5(&saved)
			if s5.Address == saved.Address && s5.Username == saved.Username {
				s5.Password = saved.Password
			}
		case "line":
			if req.LineID != "" {
				if savedLine, ok := s.cfgMgr.GetLine(req.LineID); ok {
					saved := savedLine.SOCKS5
					config.NormalizeSOCKS5(&saved)
					if s5.Address == saved.Address && s5.Username == saved.Username {
						s5.Password = saved.Password
					}
				}
			}
		}
	}

	target := strings.TrimSpace(req.TargetHost)
	if host, port, err := net.SplitHostPort(s5.Address); s5.Address == "" || err != nil || host == "" || port == "" {
		writeJSON(w, http.StatusOK, socks5.DiagnosticResult{
			OK:         false,
			Address:    s5.Address,
			TargetHost: target,
			Error: s.tr(
				"enter a valid SOCKS5 proxy address (Host:Port, e.g. 127.0.0.1:1080)",
				"请输入有效的 SOCKS5 代理地址（格式 Host:Port，例如 127.0.0.1:1080）",
			),
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	res := socks5.TestConnectivityLang(ctx, socks5.FromConfig(s5), target, s.currentLanguage())
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTestSMTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	var req struct {
		Host               string               `json:"host"`
		Port               int                  `json:"port"`
		Encryption         string               `json:"encryption"`
		Username           string               `json:"username"`
		Password           string               `json:"password"`
		ClearPassword      bool                 `json:"clear_password"`
		From               string               `json:"from"`
		To                 string               `json:"to"`
		Proxy              *socks5UpdatePayload `json:"proxy"`
		ClearProxyPassword bool                 `json:"clear_proxy_password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid json body")
		return
	}

	port := req.Port
	if port == 0 {
		port = config.DefaultSMTPPort
	}
	if port < 1 || port > 65535 {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false,
			"error": s.tr(
				"SMTP port must be between 1 and 65535",
				"SMTP 端口必须在 1 到 65535 之间",
			),
		})
		return
	}
	if !config.IsSupportedSMTPEncryption(req.Encryption) {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false,
			"error": s.tr(
				"Unsupported SMTP encryption mode",
				"不支持的 SMTP 加密模式",
			),
		})
		return
	}

	smtpCfg := config.SMTPConfig{
		Enabled:    true,
		Host:       strings.TrimSpace(req.Host),
		Port:       port,
		Encryption: config.NormalizeSMTPEncryption(req.Encryption),
		Username:   strings.TrimSpace(req.Username),
		Password:   req.Password,
		From:       strings.TrimSpace(req.From),
		To:         strings.TrimSpace(req.To),
	}

	// Anti-exfiltration: only reuse saved SMTP/proxy passwords when the caller
	// left password blank AND the destination endpoint + username match saved config.
	if s.cfgMgr != nil {
		saved := s.cfgMgr.Snapshot().Notifications.SMTP
		if smtpCfg.Password == "" && !req.ClearPassword && smtpCfg.Username != "" &&
			strings.EqualFold(smtpCfg.Host, strings.TrimSpace(saved.Host)) &&
			smtpCfg.Port == saved.Port &&
			smtpCfg.Encryption == config.NormalizeSMTPEncryption(saved.Encryption) &&
			smtpCfg.Username == strings.TrimSpace(saved.Username) {
			smtpCfg.Password = saved.Password
		}
		if req.Proxy != nil {
			proxy := config.SOCKS5Config{
				Enabled:       req.Proxy.Enabled,
				Address:       req.Proxy.Address,
				Username:      req.Proxy.Username,
				Password:      req.Proxy.Password,
				RemoteDNS:     req.Proxy.RemoteDNS,
				IPFamily:      req.Proxy.IPFamily,
				ClearPassword: req.ClearProxyPassword || req.Proxy.ClearPassword,
			}
			config.NormalizeSOCKS5(&proxy)
			if proxy.Enabled && proxy.Password == "" && !proxy.ClearPassword && proxy.Username != "" {
				savedProxy := saved.Proxy
				config.NormalizeSOCKS5(&savedProxy)
				if proxy.Address == savedProxy.Address && proxy.Username == savedProxy.Username {
					proxy.Password = savedProxy.Password
				}
			}
			proxy.ClearPassword = false
			config.NormalizeSOCKS5(&proxy)
			smtpCfg.Proxy = proxy
		}
	}

	if smtpCfg.Host == "" {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false,
			"error": s.tr(
				"enter an SMTP server host",
				"请输入 SMTP 服务器地址",
			),
		})
		return
	}
	if err := config.ValidateSMTPHost(smtpCfg.Host); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}
	if _, err := config.ParseSMTPFrom(smtpCfg.From, smtpCfg.Username); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false,
			"error": s.tr(
				"enter a valid sender email address (From) or email username",
				"请输入有效的发件人邮箱地址（From）或邮箱格式用户名",
			),
		})
		return
	}
	recipients, err := config.ParseSMTPRecipients(smtpCfg.To)
	if err != nil || len(recipients) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok": false,
			"error": s.tr(
				"enter at least one valid recipient email address (To)",
				"请输入至少一个有效的收件人邮箱地址（To）",
			),
		})
		return
	}

	disp := s.pushDisp
	if disp == nil {
		disp = notify.NewDispatcher(s.cfgMgr, s.logger)
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	if err := disp.SendTestEmail(ctx, smtpCfg, s.currentLanguage()); err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":    false,
			"error": err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"message": s.tr(
			"Test email sent successfully",
			"测试邮件已成功发送",
		),
	})
}

func (s *Server) handleESIMStatus(w http.ResponseWriter, _ *http.Request) {
	if s.esimSvc == nil {
		writeJSON(w, http.StatusOK, map[string]any{"available": false})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"available": s.esimSvc.Available(),
		"lpac_bin":  s.esimSvc.LPACBinary(),
	})
}

func (s *Server) handleESIMDiscoverSEs(w http.ResponseWriter, r *http.Request) {
	if s.esimSvc == nil {
		writeErr(w, http.StatusServiceUnavailable, "eSIM service disabled")
		return
	}
	readerID := r.URL.Query().Get("reader_id")
	ses, err := s.esimSvc.DiscoverSEs(r.Context(), readerID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ses": ses, "dual": len(ses) > 1})
}

func (s *Server) handleESIMExec(w http.ResponseWriter, r *http.Request) {
	if s.esimSvc == nil {
		writeErr(w, http.StatusServiceUnavailable, "eSIM service disabled")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	var req struct {
		ReaderID       string `json:"reader_id"`
		ReaderName     string `json:"reader_name"`
		AID            string `json:"aid"`
		Operation      string `json:"operation"`
		ActivationCode string `json:"activation_code"`
		ICCID          string `json:"iccid"`
		Nickname       string `json:"nickname"`
		Sequence       string `json:"sequence"`
	}
	decoder := json.NewDecoder(r.Body)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil || strings.TrimSpace(req.Operation) == "" {
		writeErr(w, http.StatusBadRequest, "invalid eSIM operation request")
		return
	}
	readerRef := strings.TrimSpace(req.ReaderID)
	if readerRef == "" {
		readerRef = req.ReaderName
	}
	data, err := s.esimSvc.RunOperation(r.Context(), readerRef, req.AID, esim.OperationRequest{
		Operation:      req.Operation,
		ActivationCode: req.ActivationCode,
		ICCID:          req.ICCID,
		Nickname:       req.Nickname,
		Sequence:       req.Sequence,
	}, func(step string, pdata any) {
		s.BroadcastJSON(map[string]any{"type": "esim_progress", "step": step, "data": pdata})
	})
	if err != nil {
		if errors.Is(err, esim.ErrInvalidRequest) {
			writeErr(w, http.StatusBadRequest, err.Error())
		} else {
			writeErr(w, http.StatusBadGateway, err.Error())
		}
		return
	}
	if s.logger != nil {
		s.logger.Info("eSIM operation completed",
			slog.String("operation", strings.ToLower(strings.TrimSpace(req.Operation))),
			slog.String("reader", readerRef),
		)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "data": data})
}

func (s *Server) handleQueryLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 200
	}
	entries := s.logHub.Query(logging.Filter{
		LineID: q.Get("line_id"),
		IMSI:   q.Get("imsi"),
		Slot:   q.Get("slot"),
		Module: q.Get("module"),
		Level:  q.Get("level"),
		Limit:  limit,
	})
	writeJSON(w, http.StatusOK, map[string]any{"logs": entries})
}

func (s *Server) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	s.wsMu.Lock()
	s.wsClients[conn] = struct{}{}
	s.wsMu.Unlock()
	defer s.untrackWebSocketSession(conn)
	defer s.closeWebSocketOnSessionExpiry(conn, r)()
	s.trackWebSocketSession(conn, r)

	defer func() {
		s.wsMu.Lock()
		delete(s.wsClients, conn)
		s.wsMu.Unlock()
		_ = conn.CloseNow()
	}()

	// Push initial snapshot + live log subscription
	activeCalls := []sipserver.ActiveCallSnapshot{}
	if s.sipSrv != nil {
		activeCalls = s.sipSrv.ActiveCalls()
	}
	initMsg, _ := json.Marshal(map[string]any{
		"type":         "init",
		"cards":        s.halMgr.Cards(),
		"lines":        s.supMgr.ListStatuses(),
		"active_calls": activeCalls,
	})
	_ = conn.Write(r.Context(), websocket.MessageText, initMsg)

	logSub, unsubLog := s.logHub.Subscribe(128)
	defer unsubLog()

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case entry, ok := <-logSub:
				if !ok {
					return
				}
				b, _ := json.Marshal(map[string]any{"type": "log", "entry": entry})
				_ = conn.Write(ctx, websocket.MessageText, b)
			}
		}
	}()

	for {
		if _, _, err := conn.Read(ctx); err != nil {
			return
		}
	}
}

func (s *Server) handleSoftphoneWS(w http.ResponseWriter, r *http.Request) {
	if s.sipSrv == nil {
		http.Error(w, "sip server disabled", http.StatusServiceUnavailable)
		return
	}
	conn, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer conn.CloseNow()
	defer s.untrackWebSocketSession(conn)
	defer s.closeWebSocketOnSessionExpiry(conn, r)()
	s.trackWebSocketSession(conn, r)

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var writeMu sync.Mutex
	var cidMu sync.Mutex
	var activeCID string
	getActiveCID := func() string {
		cidMu.Lock()
		defer cidMu.Unlock()
		return activeCID
	}
	setActiveCID := func(cid string) {
		cidMu.Lock()
		activeCID = cid
		cidMu.Unlock()
	}
	clearActiveCIDIf := func(cid string) {
		cidMu.Lock()
		if activeCID == cid {
			activeCID = ""
		}
		cidMu.Unlock()
	}
	defer func() {
		if cid := getActiveCID(); cid != "" {
			s.sipSrv.HangupBrowserCall(cid)
		}
	}()

	sendJSON := func(v any) {
		b, _ := json.Marshal(v)
		writeMu.Lock()
		_ = conn.Write(ctx, websocket.MessageText, b)
		writeMu.Unlock()
	}
	sendPCM := func(pcm []byte) {
		writeMu.Lock()
		_ = conn.Write(ctx, websocket.MessageBinary, pcm)
		writeMu.Unlock()
	}

	for {
		typ, data, rerr := conn.Read(ctx)
		if rerr != nil {
			return
		}
		if typ == websocket.MessageBinary {
			if cid := getActiveCID(); cid != "" {
				s.sipSrv.PushBrowserPCM16(cid, data)
			}
			continue
		}
		var cmd struct {
			Action string `json:"action"` // "dial" | "answer" | "hangup" | "dtmf"
			LineID string `json:"line_id"`
			To     string `json:"to"`
			CallID string `json:"call_id"`
			Digit  string `json:"digit"`
		}
		if json.Unmarshal(data, &cmd) != nil {
			continue
		}
		switch cmd.Action {
		case "dial":
			_, derr := s.sipSrv.DialFromBrowser(ctx, cmd.LineID, cmd.To, sipserver.BrowserDialCallbacks{
				OnDialing: func(callID string, startedAt time.Time) {
					setActiveCID(callID)
					sendJSON(map[string]any{"event": "dialing", "call_id": callID, "started_at": startedAt})
				},
				OnRinging: func(callID string) {
					sendJSON(map[string]any{"event": "ringing", "call_id": callID})
				},
				OnConnected: func(callID string, answeredAt time.Time) {
					sendJSON(map[string]any{"event": "connected", "call_id": callID, "answered_at": answeredAt})
				},
				OnPCMDown: sendPCM,
				OnEnded: func(callID, reason string) {
					clearActiveCIDIf(callID)
					sendJSON(map[string]any{"event": "ended", "call_id": callID, "reason": reason})
				},
			})
			if derr != nil {
				sendJSON(map[string]any{"event": "error", "error": derr.Error()})
			}
		case "answer":
			answeredAt, aerr := s.sipSrv.AnswerFromBrowser(cmd.CallID, sendPCM, func(reason string) {
				clearActiveCIDIf(cmd.CallID)
				sendJSON(map[string]any{"event": "ended", "call_id": cmd.CallID, "reason": reason})
			})
			if aerr != nil {
				sendJSON(map[string]any{"event": "error", "error": aerr.Error()})
			} else {
				setActiveCID(cmd.CallID)
				sendJSON(map[string]any{"event": "connected", "call_id": cmd.CallID, "answered_at": answeredAt})
			}
		case "dtmf":
			if cid := getActiveCID(); cid != "" && len(cmd.Digit) > 0 {
				s.sipSrv.SendBrowserDTMF(cid, cmd.Digit[0])
			}
		case "hangup":
			target := cmd.CallID
			if target == "" {
				target = getActiveCID()
			}
			if target != "" {
				clearActiveCIDIf(target)
				s.sipSrv.HangupBrowserCall(target)
				sendJSON(map[string]any{"event": "ended", "call_id": target, "reason": "hung up"})
			}
		}
	}
}

// BroadcastJSON pushes a real-time JSON message to all connected WebUI WebSocket clients.
func (s *Server) BroadcastJSON(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		return
	}
	s.wsMu.Lock()
	conns := make([]*websocket.Conn, 0, len(s.wsClients))
	for c := range s.wsClients {
		conns = append(conns, c)
	}
	s.wsMu.Unlock()

	for _, c := range conns {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = c.Write(ctx, websocket.MessageText, b)
		cancel()
	}
}

// EnsureTLSConfig loads configured certificates or generates a persistent ECDSA P-256 self-signed TLS cert.
func EnsureTLSConfig(srvCfg config.ServerConfig) (*tls.Config, error) {
	certPath := srvCfg.TLS.CertFile
	keyPath := srvCfg.TLS.KeyFile

	if certPath == "" || keyPath == "" {
		certDir := filepath.Join(srvCfg.DataDir, "certs")
		if err := os.MkdirAll(certDir, 0o700); err != nil {
			return nil, err
		}
		certPath = filepath.Join(certDir, "self-signed.crt")
		keyPath = filepath.Join(certDir, "self-signed.key")
		if _, err := os.Stat(certPath); os.IsNotExist(err) {
			if err := generateSelfSignedCert(certPath, keyPath, srvCfg.TLS.Domain); err != nil {
				return nil, err
			}
		}
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("load TLS keypair: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}, nil
}

func generateSelfSignedCert(certPath, keyPath, domain string) error {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	cn := "vowifigw.local"
	if domain != "" {
		cn = domain
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"VoWiFi Gateway v2"}},
		NotBefore:    time.Now().Add(-1 * time.Hour),
		NotAfter:     time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", cn},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	if lanIP := net.ParseIP(config.DetectPrimaryLANIPv4()); lanIP != nil {
		tmpl.IPAddresses = append(tmpl.IPAddresses, lanIP)
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return err
	}
	certOut, err := os.OpenFile(certPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return err
	}
	defer certOut.Close()
	_ = pem.Encode(certOut, &pem.Block{Type: "CERTIFICATE", Bytes: derBytes})

	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return err
	}
	keyOut, err := os.OpenFile(keyPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer keyOut.Close()
	return pem.Encode(keyOut, &pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"ok": false, "error": msg})
}
