package notify

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

func TestTelegramSendURL(t *testing.T) {
	got, err := telegramSendURL("", "123456:secret")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://api.telegram.org/bot123456:secret/sendMessage" {
		t.Fatalf("default Telegram URL = %q", got)
	}
	got, err = telegramSendURL("https://telegram.example.com/custom/", "123456:secret")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://telegram.example.com/custom/bot123456:secret/sendMessage" {
		t.Fatalf("custom Telegram URL = %q", got)
	}
	if _, err := telegramSendURL("ftp://invalid.example.com", "123456:secret"); err == nil {
		t.Fatal("invalid Telegram API URL accepted")
	}
	redacted := redactTelegramSecret(`Post "https://api.telegram.org/bot123456:secret/sendMessage": failed`, "123456:secret")
	if redacted != `Post "https://api.telegram.org/bot[redacted]/sendMessage": failed` {
		t.Fatalf("telegram error was not redacted: %q", redacted)
	}
}

func TestTelegramUsesItsOwnSOCKS5Proxy(t *testing.T) {
	requestCh := make(chan *http.Request, 1)
	bodyCh := make(chan map[string]any, 1)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestCh <- r
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodyCh <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	proxyAddr, hits, closeProxy := startTelegramTestSOCKS5(t)
	defer closeProxy()

	d := &Dispatcher{
		client: &http.Client{Timeout: 2 * time.Second},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tg := config.TelegramConfig{
		Enabled:  true,
		BotToken: "123456:secret",
		ChatID:   "12345",
		APIURL:   api.URL + "/custom",
		Proxy: config.SOCKS5Config{
			Enabled:  true,
			Address:  proxyAddr,
			IPFamily: "prefer_ipv4",
		},
	}
	d.postTelegram(tg, "hello telegram")

	if hits.Load() == 0 {
		t.Fatal("Telegram request did not use the configured SOCKS5 proxy")
	}
	select {
	case req := <-requestCh:
		if req.URL.Path != "/custom/bot123456:secret/sendMessage" {
			t.Fatalf("Telegram API path = %q", req.URL.Path)
		}
		body := <-bodyCh
		if body["chat_id"] != "12345" || body["text"] != "hello telegram" {
			t.Fatalf("unexpected Telegram body: %#v", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Telegram API request was not received")
	}
}

func startTelegramTestSOCKS5(t *testing.T) (string, *atomic.Int64, func()) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock SOCKS5: %v", err)
	}
	var hits atomic.Int64
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				var greeting [2]byte
				if _, err := io.ReadFull(c, greeting[:]); err != nil || greeting[0] != 5 {
					return
				}
				methods := make([]byte, int(greeting[1]))
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				if _, err := c.Write([]byte{5, 0}); err != nil {
					return
				}
				var req [4]byte
				if _, err := io.ReadFull(c, req[:]); err != nil || req[0] != 5 || req[1] != 1 {
					return
				}
				host, err := readSOCKS5Host(c, req[3])
				if err != nil {
					return
				}
				var portBuf [2]byte
				if _, err := io.ReadFull(c, portBuf[:]); err != nil {
					return
				}
				target, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBuf[:])))), 2*time.Second)
				if err != nil {
					return
				}
				defer target.Close()
				hits.Add(1)
				if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(target, c)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(c, target)
					done <- struct{}{}
				}()
				<-done
			}(conn)
		}
	}()
	return ln.Addr().String(), &hits, func() { _ = ln.Close() }
}

func readSOCKS5Host(r io.Reader, atyp byte) (string, error) {
	switch atyp {
	case 1:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return net.IP(ip[:]).String(), nil
	case 3:
		var n [1]byte
		if _, err := io.ReadFull(r, n[:]); err != nil {
			return "", err
		}
		host := make([]byte, int(n[0]))
		if _, err := io.ReadFull(r, host); err != nil {
			return "", err
		}
		return string(host), nil
	case 4:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", err
		}
		return net.IP(ip[:]).String(), nil
	default:
		return "", io.ErrUnexpectedEOF
	}
}

func TestTelegramDisconnectRepeatAndRecoveryAlerts(t *testing.T) {
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Language = "zh-CN"
		c.Notifications.Telegram.Enabled = true
		c.Notifications.Telegram.BotToken = "123456:secret"
		c.Notifications.Telegram.ChatID = "99999"
		c.Notifications.Telegram.DisconnectAlert = true
		c.Notifications.Telegram.AlertRepeatIntervalSec = 1800
	})
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "giffgaff <UK>",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101234567890",
		MSISDN:      "+447700900123",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "secret-password-1"}},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 30, 10, 0, 0, 0, time.UTC)
	var mu sync.Mutex
	var sent []string
	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.nowFn = func() time.Time { return now }
	d.sendTelegramFn = func(_ config.TelegramConfig, htmlText string) {
		mu.Lock()
		sent = append(sent, htmlText)
		mu.Unlock()
	}

	// Normal initial handshake must not emit alerts.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseTunnelSetup, ReasonCode: "tunnel_setup", ReasonText: "Establishing..."})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistering, ReasonCode: "registering", ReasonText: "Registering..."})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok", IMSRegistered: true})
	if len(sent) != 0 {
		t.Fatalf("normal startup emitted unexpected alerts: %v", sent)
	}

	// Tunnel failure with underscores and HTML chars must send 1 immediate alert, properly escaped.
	d.ObserveLineStatus(supervisor.LineStatus{
		LineID:     "1",
		Phase:      supervisor.PhaseTunnelSetup,
		ReasonCode: "tunnel_network",
		ReasonText: "IKE_AUTH timeout <peer>",
		Tunnel:     epdg.StatusSnapshot{State: epdg.StateDown, ReasonCode: "tunnel_network", ReasonText: "IKE_AUTH timeout <peer>"},
	})
	if len(sent) != 1 {
		t.Fatalf("expected 1 immediate alert, got %d: %v", len(sent), sent)
	}
	if !strings.Contains(sent[0], "DOWN · tunnel_network") ||
		!strings.Contains(sent[0], "IKE_AUTH timeout &lt;peer&gt;") ||
		!strings.Contains(sent[0], "giffgaff &lt;UK&gt;") {
		t.Fatalf("unexpected alert payload: %s", sent[0])
	}

	// Auto-retries before 1800s must not spam duplicate alerts.
	now = now.Add(300 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseTunnelSetup, ReasonCode: "tunnel_setup", ReasonText: "Establishing..."})
	d.ObserveLineStatus(supervisor.LineStatus{
		LineID:     "1",
		Phase:      supervisor.PhaseTunnelSetup,
		ReasonCode: "tunnel_network",
		ReasonText: "IKE_AUTH timeout <peer>",
		Tunnel:     epdg.StatusSnapshot{State: epdg.StateDown, ReasonCode: "tunnel_network", ReasonText: "IKE_AUTH timeout <peer>"},
	})
	d.CheckPendingAlerts()
	if len(sent) != 1 {
		t.Fatalf("expected repeat suppression before 1800s, got %d alerts: %v", len(sent), sent)
	}

	// At t + 1800s while retrying, CheckPendingAlerts must send 1 repeat reminder carrying underlying fault reason.
	now = now.Add(1500 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseTunnelSetup, ReasonCode: "tunnel_setup", ReasonText: "Establishing..."})
	if len(sent) != 2 {
		t.Fatalf("expected 1 repeat reminder at 1800s, got %d: %v", len(sent), sent)
	}
	if !strings.Contains(sent[1], "持续未恢复提醒") ||
		!strings.Contains(sent[1], "30m0s") ||
		!strings.Contains(sent[1], "IKE_AUTH timeout &lt;peer&gt;") {
		t.Fatalf("unexpected repeat payload: %s", sent[1])
	}

	// Re-registering back to OK must send 1 recovery notification with total downtime.
	now = now.Add(600 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok", IMSRegistered: true})
	if len(sent) != 3 {
		t.Fatalf("expected 1 recovery notification, got %d: %v", len(sent), sent)
	}
	if !strings.Contains(sent[2], "已恢复上线") || !strings.Contains(sent[2], "40m0s") {
		t.Fatalf("unexpected recovery payload: %s", sent[2])
	}

	// Unplug sends immediate NO_CARD alert; manual STOP clears incident so no repeat reminder fires.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card", ReasonText: "SIM card or USB reader unplugged"})
	if len(sent) != 4 || !strings.Contains(sent[3], "NO_CARD") {
		t.Fatalf("expected NO_CARD alert, got %v", sent)
	}
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseStopped, ReasonCode: "stopped"})
	now = now.Add(3600 * time.Second)
	d.CheckPendingAlerts()
	if len(sent) != 4 {
		t.Fatalf("manual stop did not clear active incident: %v", sent)
	}

	// Static unplug incident repeats on CheckPendingAlerts without any new status update.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card", ReasonText: "SIM card or USB reader unplugged"})
	now = now.Add(1800 * time.Second)
	d.CheckPendingAlerts()
	if len(sent) != 6 || !strings.Contains(sent[5], "NO_CARD") || !strings.Contains(sent[5], "30m0s") {
		t.Fatalf("expected static repeat reminder, got %v", sent)
	}

	// Shutdown context suppresses further alerts.
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	d.SetContext(ctx)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	if len(sent) != 6 {
		t.Fatalf("shutdown context did not suppress alert: %v", sent)
	}
}

func TestPostTelegramHTMLUsesHTMLParseMode(t *testing.T) {
	bodyCh := make(chan map[string]any, 1)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodyCh <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	d := &Dispatcher{
		client: &http.Client{Timeout: 2 * time.Second},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tg := config.TelegramConfig{
		Enabled:  true,
		BotToken: "123456:secret",
		ChatID:   "12345",
		APIURL:   api.URL,
	}
	d.postTelegramHTML(tg, "<b>NO_CARD</b> IKE_AUTH")
	select {
	case body := <-bodyCh:
		if body["parse_mode"] != "HTML" || body["text"] != "<b>NO_CARD</b> IKE_AUTH" {
			t.Fatalf("unexpected Telegram HTML payload: %#v", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Telegram HTML request not received")
	}
}

func TestManualReconnectDoesNotAlertAndNeverFormatsDownOK(t *testing.T) {
	if got := formatAlertStatus(supervisor.PhaseTunnelSetup, "ok", true); got != "DOWN" {
		t.Fatalf("formatAlertStatus(DOWN, ok) = %q, want DOWN", got)
	}
	if got := formatAlertStatus(supervisor.PhaseTunnelSetup, "", true); got != "DOWN" {
		t.Fatalf("formatAlertStatus(DOWN, empty) = %q, want DOWN", got)
	}
	if got := formatAlertStatus(supervisor.PhaseTunnelSetup, "tunnel_network", true); got != "DOWN · tunnel_network" {
		t.Fatalf("formatAlertStatus(DOWN, tunnel_network) = %q, want DOWN · tunnel_network", got)
	}

	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram.Enabled = true
		c.Notifications.Telegram.BotToken = "123456:secret"
		c.Notifications.Telegram.ChatID = "99999"
		c.Notifications.Telegram.DisconnectAlert = true
		c.Notifications.Telegram.AlertRepeatIntervalSec = 1800
	})
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "giffgaff",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101234567890",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "secret-password-1"}},
	}); err != nil {
		t.Fatal(err)
	}

	var sent []string
	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.sendTelegramFn = func(_ config.TelegramConfig, htmlText string) {
		sent = append(sent, htmlText)
	}

	// Online -> manual stop / manual reconnect -> re-connecting -> online must emit 0 alerts.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok", IMSRegistered: true})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseStopped, ReasonCode: "stopped"})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseTunnelSetup, ReasonCode: "tunnel_setup"})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistering, ReasonCode: "registering"})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok", IMSRegistered: true})
	if len(sent) != 0 {
		t.Fatalf("manual reconnect emitted unexpected alerts: %v", sent)
	}

	// A stale StateDown with ReasonCode=="ok" while not online must not be treated as a fault alert.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseStopped, ReasonCode: "stopped"})
	d.ObserveLineStatus(supervisor.LineStatus{
		LineID:     "1",
		Phase:      supervisor.PhaseTunnelSetup,
		ReasonCode: "ok",
		Tunnel:     epdg.StatusSnapshot{State: epdg.StateDown, ReasonCode: "ok"},
	})
	if len(sent) != 0 {
		t.Fatalf("StateDown with ok reason emitted unexpected alert: %v", sent)
	}
}

func TestStartupNotificationAndGraceWindow(t *testing.T) {
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Language = "en"
		c.Notifications.Telegram.Enabled = true
		c.Notifications.Telegram.BotToken = "123456:secret"
		c.Notifications.Telegram.ChatID = "99999"
		c.Notifications.Telegram.DisconnectAlert = true
		c.Notifications.Telegram.AlertRepeatIntervalSec = 1800
	})
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "SIM 234-10",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101234567890",
		MSISDN:      "+447700900123",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "secret-password-1"}},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "2",
		Name:        "Disabled SIM",
		Enabled:     false,
		ICCID:       "8944100000000000002",
		IMSI:        "234101234567891",
		SIPAccounts: []config.SIPAccount{{Username: "sim2", Password: "secret-password-2"}},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 30, 11, 30, 0, 0, time.UTC)
	var sent []string
	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.nowFn = func() time.Time { return now }
	d.sendTelegramFn = func(_ config.TelegramConfig, htmlText string) {
		sent = append(sent, htmlText)
	}

	// 1. NotifyStartup sends startup notification listing only enabled lines.
	d.NotifyStartup(20 * time.Second)
	if len(sent) != 1 {
		t.Fatalf("expected 1 startup notification, got %d: %v", len(sent), sent)
	}
	if !strings.Contains(sent[0], "🚀") ||
		!strings.Contains(sent[0], "SIM 234-10 (+447700900123)") ||
		strings.Contains(sent[0], "Disabled SIM") {
		t.Fatalf("unexpected startup payload: %s", sent[0])
	}

	// 2. Transient NO_CARD during startup grace window must not alert, nor trigger recovery when reaching OK.
	d.ObserveLineStatus(supervisor.LineStatus{
		LineID:     "1",
		Phase:      supervisor.PhaseNoCard,
		ReasonCode: "no_card",
		ReasonText: "SIM card not present in any connected reader",
	})
	d.CheckPendingAlerts()
	if len(sent) != 1 {
		t.Fatalf("startup grace suppressed alert failed, got %d: %v", len(sent), sent)
	}
	now = now.Add(5 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok", IMSRegistered: true})
	if len(sent) != 1 {
		t.Fatalf("reaching OK after suppressed startup incident emitted unexpected message: %v", sent)
	}

	// 3. A line still genuinely stuck in NO_CARD after the 20s grace window must alert via CheckPendingAlerts.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseStopped, ReasonCode: "stopped"})
	d.ObserveLineStatus(supervisor.LineStatus{
		LineID:     "1",
		Phase:      supervisor.PhaseNoCard,
		ReasonCode: "no_card",
		ReasonText: "SIM card not present in any connected reader",
	})
	if len(sent) != 1 {
		t.Fatalf("NO_CARD inside grace window emitted alert early: %v", sent)
	}
	now = now.Add(16 * time.Second) // t = +21s, past 20s grace
	d.CheckPendingAlerts()
	if len(sent) != 2 || !strings.Contains(sent[1], "NO_CARD") || !strings.Contains(sent[1], "Disconnect / Fault Alert") {
		t.Fatalf("expected fault alert after grace expiry, got %v", sent)
	}
}

func TestNotifyAPISMSFailureReusesDisconnectAlertToggle(t *testing.T) {
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Language = "en"
		c.Notifications.Telegram = config.TelegramConfig{
			Enabled:         true,
			BotToken:        "123:tok",
			ChatID:          "999",
			DisconnectAlert: true,
		}
	})

	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	now := time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC)
	d.nowFn = func() time.Time { return now }

	var sent []string
	d.sendTelegramFn = func(_ config.TelegramConfig, htmlText string) {
		sent = append(sent, htmlText)
	}

	// Activate startup grace window; API SMS failures must NOT be suppressed during startup grace.
	d.NotifyStartup(20 * time.Second)
	if len(sent) != 1 {
		t.Fatalf("expected startup notice, got %d: %v", len(sent), sent)
	}

	line := config.LineConfig{ID: "1", Name: "UK <Main>", IMSI: "234101234567890", MSISDN: "+447700900001"}
	longBody := strings.Repeat("A", 210) + "&<end>"
	d.NotifyAPISMSFailure(APISMSFailureAlert{
		Line:       &line,
		IMSI:       line.IMSI,
		To:         "+447700900123",
		Body:       longBody,
		HTTPStatus: http.StatusBadGateway,
		Reason:     "SIP 503 <temp> & retry",
	})
	if len(sent) != 2 {
		t.Fatalf("expected API failure alert during grace window, got %d: %v", len(sent), sent)
	}
	msg := sent[1]
	for _, want := range []string{
		"VoWiFi API SMS Send Failed",
		"UK &lt;Main&gt; (+447700900001)",
		"234101234567890",
		"+447700900123",
		"HTTP 502",
		"SIP 503 &lt;temp&gt; &amp; retry",
		strings.Repeat("A", 200) + "...",
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("alert message missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "&lt;end&gt;") {
		t.Fatalf("body was not truncated at 200 runes:\n%s", msg)
	}

	// HTTPStatus == 0 renders SMSC RP-ERROR stage.
	d.NotifyAPISMSFailure(APISMSFailureAlert{
		Line:   &line,
		To:     "+447700900123",
		Reason: "SMSC rejected SMS: RP-Cause 21",
	})
	if len(sent) != 3 || !strings.Contains(sent[2], "SMSC Submit Report (RP-ERROR)") {
		t.Fatalf("expected RP-ERROR stage message, got %v", sent[2:])
	}

	// DisconnectAlert=false disables alert.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram.DisconnectAlert = false
	})
	d.NotifyAPISMSFailure(APISMSFailureAlert{HTTPStatus: http.StatusBadRequest, Reason: "bad json"})
	if len(sent) != 3 {
		t.Fatalf("expected alert suppressed when disconnect_alert=false, got %d", len(sent))
	}

	// Telegram.Enabled=false disables alert even when DisconnectAlert=true.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram.DisconnectAlert = true
		c.Notifications.Telegram.Enabled = false
	})
	d.NotifyAPISMSFailure(APISMSFailureAlert{HTTPStatus: http.StatusBadRequest, Reason: "bad json"})
	if len(sent) != 3 {
		t.Fatalf("expected alert suppressed when telegram.enabled=false, got %d", len(sent))
	}
}

func TestPerLineTelegramAlertTargetsAndMasterSwitch(t *testing.T) {
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Language = "en"
		c.Notifications.Telegram = config.TelegramConfig{
			Enabled:                true,
			BotToken:               "g-tok",
			ChatID:                 "g-chat",
			DisconnectAlert:        true,
			AlertRepeatIntervalSec: 1800,
		}
	})
	upsert := func(id, imsi, alertMode, tok, chat string) config.LineConfig {
		l, err := cfgMgr.UpsertLine(config.LineConfig{
			ID:          id,
			Name:        "Line " + id,
			Enabled:     true,
			ICCID:       "894410000000000000" + id,
			IMSI:        imsi,
			SIPAccounts: []config.SIPAccount{{Username: "sim" + id, Password: "pw" + id}},
			Notifications: config.LineNotificationsConfig{
				Telegram: config.LineTelegramConfig{
					AlertMode: alertMode,
					BotToken:  tok,
					ChatID:    chat,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	lineGlobal := upsert("1", "234101000000001", "global", "unused", "unused")
	lineCustom := upsert("2", "234101000000002", "custom", "tok-2", "chat-2")
	lineBoth := upsert("3", "234101000000003", "both", "", "chat-3")
	lineBothEmpty := upsert("4", "234101000000004", "both", "", "")
	lineCustomEmpty := upsert("5", "234101000000005", "custom", "", "")
	lineOff := upsert("6", "234101000000006", "off", "tok-6", "chat-6")

	now := time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC)
	var sent []string
	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.nowFn = func() time.Time { return now }
	d.sendTelegramFn = func(tg config.TelegramConfig, _ string) {
		sent = append(sent, tg.BotToken+":"+tg.ChatID)
	}
	take := func() string {
		out := strings.Join(sent, ",")
		sent = nil
		return out
	}

	// ObserveLineStatus routing
	d.ObserveLineStatus(supervisor.LineStatus{LineID: lineGlobal.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	if got := take(); got != "g-tok:g-chat" {
		t.Fatalf("lineGlobal targets = %q, want g-tok:g-chat", got)
	}
	d.ObserveLineStatus(supervisor.LineStatus{LineID: lineCustom.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	if got := take(); got != "tok-2:chat-2" {
		t.Fatalf("lineCustom targets = %q, want tok-2:chat-2", got)
	}
	d.ObserveLineStatus(supervisor.LineStatus{LineID: lineBoth.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	if got := take(); got != "g-tok:g-chat,g-tok:chat-3" {
		t.Fatalf("lineBoth targets = %q, want g-tok:g-chat,g-tok:chat-3", got)
	}
	d.ObserveLineStatus(supervisor.LineStatus{LineID: lineBothEmpty.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	if got := take(); got != "g-tok:g-chat" {
		t.Fatalf("lineBothEmpty targets = %q, want g-tok:g-chat", got)
	}
	d.ObserveLineStatus(supervisor.LineStatus{LineID: lineCustomEmpty.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	if got := take(); got != "" {
		t.Fatalf("lineCustomEmpty targets = %q, want empty", got)
	}
	d.ObserveLineStatus(supervisor.LineStatus{LineID: lineOff.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	if got := take(); got != "" {
		t.Fatalf("lineOff targets = %q, want empty", got)
	}

	// CheckPendingAlerts routes repeat reminders per line.
	now = now.Add(1800 * time.Second)
	d.CheckPendingAlerts()
	gotRepeat := sent
	sent = nil
	joinedRepeat := strings.Join(gotRepeat, ",")
	for _, want := range []string{"tok-2:chat-2", "g-tok:chat-3"} {
		if !strings.Contains(joinedRepeat, want) {
			t.Fatalf("CheckPendingAlerts missing target %q in %q", want, joinedRepeat)
		}
	}
	if len(gotRepeat) != 5 {
		t.Fatalf("expected 5 repeat targets (global + custom + both(2) + bothEmpty(1)), got %d: %v", len(gotRepeat), gotRepeat)
	}

	// NotifyAPISMSFailure routes per line.
	d.NotifyAPISMSFailure(APISMSFailureAlert{Line: &lineCustom, HTTPStatus: http.StatusBadGateway, Reason: "fail"})
	if got := take(); got != "tok-2:chat-2" {
		t.Fatalf("API failure custom targets = %q, want tok-2:chat-2", got)
	}
	d.NotifyAPISMSFailure(APISMSFailureAlert{Line: &lineOff, HTTPStatus: http.StatusBadGateway, Reason: "fail"})
	if got := take(); got != "" {
		t.Fatalf("API failure off targets = %q, want empty", got)
	}

	// Empty global BotToken/ChatID must still allow custom line alerts when Enabled && DisconnectAlert.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram.BotToken = ""
		c.Notifications.Telegram.ChatID = ""
	})
	d.NotifyAPISMSFailure(APISMSFailureAlert{Line: &lineCustom, HTTPStatus: http.StatusBadGateway, Reason: "fail"})
	if got := take(); got != "tok-2:chat-2" {
		t.Fatalf("custom alert with empty global creds = %q, want tok-2:chat-2", got)
	}

	// Master switch DisconnectAlert=false suppresses ALL Telegram alerts including custom lines.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram.BotToken = "g-tok"
		c.Notifications.Telegram.ChatID = "g-chat"
		c.Notifications.Telegram.DisconnectAlert = false
	})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: lineCustom.ID, Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: lineCustom.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	d.NotifyAPISMSFailure(APISMSFailureAlert{Line: &lineCustom, HTTPStatus: http.StatusBadGateway, Reason: "fail"})
	d.NotifyAPISMSFailure(APISMSFailureAlert{Line: &lineBoth, HTTPStatus: http.StatusBadGateway, Reason: "fail"})
	now = now.Add(1800 * time.Second)
	d.CheckPendingAlerts()
	if got := take(); got != "" {
		t.Fatalf("master switch DisconnectAlert=false leaked alerts to %q", got)
	}
}

func TestPerLineTelegramPushTargetsForSMSAndCalls(t *testing.T) {
	var mu sync.Mutex
	type hit struct {
		path string
		chat string
	}
	var hits []hit
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		mu.Lock()
		hits = append(hits, hit{path: r.URL.Path, chat: body["chat_id"].(string)})
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram = config.TelegramConfig{
			Enabled:      true,
			BotToken:     "g-tok",
			ChatID:       "g-chat",
			APIURL:       api.URL,
			IncomingSMS:  true,
			IncomingCall: true,
		}
	})
	upsert := func(id, imsi, pushMode, tok, chat string) config.LineConfig {
		l, err := cfgMgr.UpsertLine(config.LineConfig{
			ID:          id,
			Name:        "Line " + id,
			Enabled:     true,
			ICCID:       "894410000000000001" + id,
			IMSI:        imsi,
			SIPAccounts: []config.SIPAccount{{Username: "sim" + id, Password: "pw" + id}},
			Notifications: config.LineNotificationsConfig{
				Telegram: config.LineTelegramConfig{
					PushMode: pushMode,
					BotToken: tok,
					ChatID:   chat,
				},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	lineGlobal := upsert("1", "234102000000001", "global", "", "")
	lineCustom := upsert("2", "234102000000002", "custom", "tok-2", "")
	lineBoth := upsert("3", "234102000000003", "both", "tok-3", "chat-3")
	lineBothEmpty := upsert("4", "234102000000004", "both", "", "")
	lineOff := upsert("5", "234102000000005", "off", "tok-5", "chat-5")

	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	waitHits := func(want int) []hit {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(hits)
			mu.Unlock()
			if n >= want {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		mu.Lock()
		out := append([]hit(nil), hits...)
		hits = nil
		mu.Unlock()
		return out
	}
	containsHit := func(list []hit, tok, chat string) bool {
		wantPath := "/bot" + tok + "/sendMessage"
		for _, h := range list {
			if h.path == wantPath && h.chat == chat {
				return true
			}
		}
		return false
	}

	// SMS routing across global, custom (token-only fallback to global chat), both, both(empty), off.
	d.NotifyIncomingSMS(lineGlobal, "+100", "hi")
	if got := waitHits(1); len(got) != 1 || !containsHit(got, "g-tok", "g-chat") {
		t.Fatalf("SMS global hits = %+v", got)
	}
	d.NotifyIncomingSMS(lineCustom, "+100", "hi")
	if got := waitHits(1); len(got) != 1 || !containsHit(got, "tok-2", "g-chat") {
		t.Fatalf("SMS custom hits = %+v", got)
	}
	d.NotifyIncomingSMS(lineBoth, "+100", "hi")
	if got := waitHits(2); len(got) != 2 || !containsHit(got, "g-tok", "g-chat") || !containsHit(got, "tok-3", "chat-3") {
		t.Fatalf("SMS both hits = %+v", got)
	}
	d.NotifyIncomingSMS(lineBothEmpty, "+100", "hi")
	if got := waitHits(1); len(got) != 1 || !containsHit(got, "g-tok", "g-chat") {
		t.Fatalf("SMS bothEmpty hits = %+v", got)
	}
	d.NotifyIncomingSMS(lineOff, "+100", "hi")
	if got := waitHits(0); len(got) != 0 {
		t.Fatalf("SMS off hits = %+v, want empty", got)
	}

	// Incoming call routing uses PushMode too; test with empty global credentials and full custom target.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram.BotToken = ""
		c.Notifications.Telegram.ChatID = ""
	})
	d.NotifyIncomingCall(lineBoth, "+200")
	if got := waitHits(1); len(got) != 1 || !containsHit(got, "tok-3", "chat-3") {
		t.Fatalf("Call both with empty global hits = %+v", got)
	}
	d.NotifyIncomingCall(lineOff, "+200")
	if got := waitHits(0); len(got) != 0 {
		t.Fatalf("Call off hits = %+v, want empty", got)
	}
}

func TestPostTelegramHTMLSilentDisableNotification(t *testing.T) {
	bodyCh := make(chan map[string]any, 2)
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		bodyCh <- body
		w.WriteHeader(http.StatusOK)
	}))
	defer api.Close()

	d := &Dispatcher{
		client: &http.Client{Timeout: 2 * time.Second},
		logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	tg := config.TelegramConfig{Enabled: true, BotToken: "123:tok", ChatID: "999", APIURL: api.URL}

	d.postTelegramHTMLSilent(tg, "<b>brief</b>", true)
	select {
	case body := <-bodyCh:
		if body["disable_notification"] != true {
			t.Fatalf("expected disable_notification=true, got %#v", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("silent Telegram request not received")
	}

	d.postTelegramHTMLSilent(tg, "<b>loud</b>", false)
	select {
	case body := <-bodyCh:
		if _, exists := body["disable_notification"]; exists {
			t.Fatalf("expected disable_notification omitted when silent=false, got %#v", body)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("normal Telegram request not received")
	}
}

func TestTelegramAlertNoiseModesSilentGraceAndManualStop(t *testing.T) {
	type tgEvent struct {
		text   string
		silent bool
	}
	cfgMgr, err := config.LoadOrInit(filepath.Join(t.TempDir(), "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Language = "zh-CN"
		c.Notifications.Telegram = config.TelegramConfig{
			Enabled:                true,
			BotToken:               "123:tok",
			ChatID:                 "999",
			DisconnectAlert:        true,
			AlertRepeatIntervalSec: 1800,
			AlertNoiseMode:         config.AlertNoiseModeSuppress,
			AlertNoiseGraceSec:     60,
			AlertNoiseSilent:       true,
		}
	})
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "giffgaff",
		Enabled:     true,
		ICCID:       "8944100000000000001",
		IMSI:        "234101234567890",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "pw1"}},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 31, 10, 0, 0, 0, time.UTC)
	var events []tgEvent
	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.nowFn = func() time.Time { return now }
	d.sendTelegramOptsFn = func(_ config.TelegramConfig, htmlText string, silent bool) {
		events = append(events, tgEvent{text: htmlText, silent: silent})
	}
	take := func() []tgEvent {
		out := append([]tgEvent(nil), events...)
		events = nil
		return out
	}

	// 1. Suppress mode: recovery within grace emits 0 messages.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card", ReasonText: "SIM unplugged"})
	now = now.Add(30 * time.Second)
	d.CheckPendingAlerts()
	if got := take(); len(got) != 0 {
		t.Fatalf("suppress mode alerted before grace expired: %+v", got)
	}
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	if got := take(); len(got) != 0 {
		t.Fatalf("suppress mode emitted message on recovery inside grace: %+v", got)
	}

	// 2. Suppress mode: outage exceeding grace emits normal audible alert with root cause even while retrying, then audible recovery.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card", ReasonText: "SIM unplugged"})
	now = now.Add(30 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseTunnelSetup, ReasonCode: "tunnel_setup", ReasonText: "Establishing..."})
	now = now.Add(31 * time.Second)
	d.CheckPendingAlerts()
	got := take()
	if len(got) != 1 || got[0].silent || !strings.Contains(got[0].text, "NO_CARD") || !strings.Contains(got[0].text, "SIM unplugged") {
		t.Fatalf("expected audible root-cause alert after grace, got %+v", got)
	}
	now = now.Add(60 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	got = take()
	if len(got) != 1 || got[0].silent || !strings.Contains(got[0].text, "已恢复上线") {
		t.Fatalf("expected audible normal recovery after alert, got %+v", got)
	}

	// 3. Recovery-only mode with silent=true: recovery within grace emits 1 silent noise_recovery with fault reason.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram.AlertNoiseMode = config.AlertNoiseModeRecoveryOnly
		c.Notifications.Telegram.AlertNoiseSilent = true
	})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card", ReasonText: "Reader reset"})
	now = now.Add(20 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	got = take()
	if len(got) != 1 || !got[0].silent ||
		!strings.Contains(got[0].text, "短时中断已自动恢复") ||
		!strings.Contains(got[0].text, "20s") ||
		!strings.Contains(got[0].text, "NO_CARD") ||
		!strings.Contains(got[0].text, "Reader reset") {
		t.Fatalf("expected silent noise_recovery with root cause, got %+v", got)
	}

	// 4. Recovery-only mode with silent=false sends non-silent noise_recovery.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.Telegram.AlertNoiseSilent = false
	})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card", ReasonText: "Reader reset"})
	now = now.Add(15 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	got = take()
	if len(got) != 1 || got[0].silent || !strings.Contains(got[0].text, "短时中断已自动恢复") {
		t.Fatalf("expected non-silent noise_recovery when AlertNoiseSilent=false, got %+v", got)
	}

	// 5. Manual stop inside noise grace cancels pending alert without sending anything.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	now = now.Add(10 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseStopped, ReasonCode: "stopped"})
	now = now.Add(120 * time.Second)
	d.CheckPendingAlerts()
	if got := take(); len(got) != 0 {
		t.Fatalf("manual stop inside grace leaked alerts: %+v", got)
	}

	// 6. Startup grace suppresses noise_recovery when fault+recovery happen inside startup grace.
	d.NotifyStartup(45 * time.Second)
	_ = take()
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	now = now.Add(10 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	if got := take(); len(got) != 0 {
		t.Fatalf("startup grace leaked noise_recovery: %+v", got)
	}
}
