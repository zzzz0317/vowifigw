package notify

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"mime"
	"net"
	"net/mail"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/supervisor"
)

type capturedEmail struct {
	from    string
	rcpts   []string
	authRaw string
	subject string
	body    string
	raw     string
}

type mockSMTPServer struct {
	ln        net.Listener
	host      string
	port      int
	tlsCfg    *tls.Config
	rootCAs   *x509.CertPool
	implicit  bool
	startTLS  bool
	authLogin bool

	mu     sync.Mutex
	emails []capturedEmail
}

func startMockSMTPServer(t *testing.T, implicit, startTLS, authLogin bool) *mockSMTPServer {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		MinVersion:   tls.VersionTLS12,
	}

	var ln net.Listener
	if implicit {
		ln, err = tls.Listen("tcp4", "127.0.0.1:0", tlsCfg)
	} else {
		ln, err = net.Listen("tcp4", "127.0.0.1:0")
	}
	if err != nil {
		t.Fatal(err)
	}
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	ms := &mockSMTPServer{
		ln:        ln,
		host:      host,
		port:      port,
		tlsCfg:    tlsCfg,
		rootCAs:   pool,
		implicit:  implicit,
		startTLS:  startTLS,
		authLogin: authLogin,
	}
	go ms.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return ms
}

func (ms *mockSMTPServer) serve() {
	for {
		conn, err := ms.ln.Accept()
		if err != nil {
			return
		}
		go ms.handleConn(conn)
	}
}

func (ms *mockSMTPServer) handleConn(conn net.Conn) {
	defer conn.Close()
	r := bufio.NewReader(conn)
	writeLine := func(s string) {
		_, _ = io.WriteString(conn, s+"\r\n")
	}
	var cur capturedEmail
	inTLS := ms.implicit

	writeLine("220 mock.smtp ESMTP ready")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO"):
			writeLine("250-mock.smtp")
			if ms.startTLS && !inTLS {
				writeLine("250-STARTTLS")
			}
			if ms.authLogin {
				writeLine("250 AUTH LOGIN")
			} else {
				writeLine("250 AUTH PLAIN")
			}
		case upper == "STARTTLS":
			writeLine("220 Ready to start TLS")
			tlsConn := tls.Server(conn, ms.tlsCfg)
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn = tlsConn
			r = bufio.NewReader(conn)
			inTLS = true
		case strings.HasPrefix(upper, "AUTH PLAIN"):
			parts := strings.SplitN(line, " ", 3)
			if len(parts) == 3 {
				cur.authRaw = "PLAIN:" + parts[2]
			}
			writeLine("235 Authentication successful")
		case upper == "AUTH LOGIN":
			writeLine("334 " + base64.StdEncoding.EncodeToString([]byte("Username:")))
			uEnc, err := r.ReadString('\n')
			if err != nil {
				return
			}
			writeLine("334 " + base64.StdEncoding.EncodeToString([]byte("Password:")))
			pEnc, err := r.ReadString('\n')
			if err != nil {
				return
			}
			u, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(uEnc))
			p, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(pEnc))
			cur.authRaw = "LOGIN:" + string(u) + ":" + string(p)
			writeLine("235 Authentication successful")
		case strings.HasPrefix(upper, "MAIL FROM:"):
			cur.from = strings.Trim(strings.TrimSpace(line[len("MAIL FROM:"):]), "<>")
			writeLine("250 OK")
		case strings.HasPrefix(upper, "RCPT TO:"):
			cur.rcpts = append(cur.rcpts, strings.Trim(strings.TrimSpace(line[len("RCPT TO:"):]), "<>"))
			writeLine("250 OK")
		case upper == "DATA":
			writeLine("354 End data with <CR><LF>.<CR><LF>")
			var data strings.Builder
			for {
				dl, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if strings.TrimRight(dl, "\r\n") == "." {
					break
				}
				data.WriteString(dl)
			}
			cur.raw = data.String()
			if msg, err := mail.ReadMessage(strings.NewReader(cur.raw)); err == nil {
				dec := new(mime.WordDecoder)
				subj, _ := dec.DecodeHeader(msg.Header.Get("Subject"))
				cur.subject = subj
				bodyRaw, _ := io.ReadAll(msg.Body)
				bodyDecoded, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(string(bodyRaw), "\r\n", ""))
				if err == nil {
					cur.body = string(bodyDecoded)
				}
			}
			ms.mu.Lock()
			ms.emails = append(ms.emails, cur)
			ms.mu.Unlock()
			cur = capturedEmail{}
			writeLine("250 Queued")
		case upper == "QUIT":
			writeLine("221 Bye")
			return
		default:
			writeLine("500 Unknown command")
		}
	}
}

func (ms *mockSMTPServer) takeEmails() []capturedEmail {
	ms.mu.Lock()
	defer ms.mu.Unlock()
	out := append([]capturedEmail(nil), ms.emails...)
	ms.emails = nil
	return out
}

func TestSMTPClientModesAuthAndSOCKS5(t *testing.T) {
	// 1. STARTTLS + AUTH PLAIN + SOCKS5 proxy + UTF-8 Q-encoded Subject & Base64 body.
	ms := startMockSMTPServer(t, false, true, false)
	proxyAddr, hits, closeProxy := startTelegramTestSOCKS5(t)
	defer closeProxy()

	d := &Dispatcher{
		logger:      slog.New(slog.NewTextHandler(io.Discard, nil)),
		smtpRootCAs: ms.rootCAs,
		nowFn:       func() time.Time { return time.Date(2026, 12, 31, 8, 0, 0, 0, time.UTC) },
	}
	cfg := config.SMTPConfig{
		Enabled:    true,
		Host:       ms.host,
		Port:       ms.port,
		Encryption: config.SMTPEncryptionStartTLS,
		Username:   "bot@example.com",
		Password:   "s3cr3t",
		From:       "VoWiFiGW <bot@example.com>",
		To:         "ops@example.com",
		Proxy:      config.SOCKS5Config{Enabled: true, Address: proxyAddr},
	}
	if err := d.sendSMTPEmail(context.Background(), cfg, "[VoWiFiGW] 中文测试", "第一行\n第二行"); err != nil {
		t.Fatalf("STARTTLS send failed: %v", err)
	}
	if hits.Load() == 0 {
		t.Fatal("SMTP request did not traverse SOCKS5 proxy")
	}
	emails := ms.takeEmails()
	if len(emails) != 1 || emails[0].subject != "[VoWiFiGW] 中文测试" || emails[0].body != "第一行\r\n第二行" {
		t.Fatalf("unexpected STARTTLS email: %+v", emails)
	}
	wantPlain := "PLAIN:" + base64.StdEncoding.EncodeToString([]byte("\x00bot@example.com\x00s3cr3t"))
	if emails[0].authRaw != wantPlain {
		t.Fatalf("AUTH PLAIN = %q, want %q", emails[0].authRaw, wantPlain)
	}

	// 2. Implicit TLS + AUTH LOGIN.
	msTLS := startMockSMTPServer(t, true, false, true)
	d.smtpRootCAs = msTLS.rootCAs
	cfgTLS := config.SMTPConfig{
		Enabled:    true,
		Host:       msTLS.host,
		Port:       msTLS.port,
		Encryption: config.SMTPEncryptionTLS,
		Username:   "loginuser@example.com",
		Password:   "loginpass",
		From:       "",
		To:         "a@example.com, b@example.com",
	}
	if err := d.SendTestEmail(context.Background(), cfgTLS, "zh-CN"); err != nil {
		t.Fatalf("implicit TLS SendTestEmail failed: %v", err)
	}
	emails = msTLS.takeEmails()
	if len(emails) != 1 || emails[0].authRaw != "LOGIN:loginuser@example.com:loginpass" ||
		emails[0].from != "loginuser@example.com" || len(emails[0].rcpts) != 2 ||
		!strings.Contains(emails[0].subject, "SMTP 测试邮件") {
		t.Fatalf("unexpected implicit TLS email: %+v", emails)
	}

	// 3. STARTTLS fails closed if server does not advertise STARTTLS.
	msPlain := startMockSMTPServer(t, false, false, false)
	d.smtpRootCAs = msPlain.rootCAs
	cfgFail := cfgTLS
	cfgFail.Host = msPlain.host
	cfgFail.Port = msPlain.port
	cfgFail.Encryption = config.SMTPEncryptionStartTLS
	if err := d.sendSMTPEmail(context.Background(), cfgFail, "sub", "body"); err == nil {
		t.Fatal("expected error when server lacks STARTTLS")
	}

	// 4. Plaintext ("none") allows configured AUTH PLAIN explicitly.
	cfgNone := cfgFail
	cfgNone.Encryption = config.SMTPEncryptionNone
	if err := d.sendSMTPEmail(context.Background(), cfgNone, "plain", "hello"); err != nil {
		t.Fatalf("none encryption send failed: %v", err)
	}
	if got := msPlain.takeEmails(); len(got) != 1 || got[0].subject != "plain" {
		t.Fatalf("unexpected none-encryption emails: %+v", got)
	}
}

func TestDispatcherSMTPRoutingMasterSwitchAndChannelIndependence(t *testing.T) {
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
			IncomingSMS:            true,
			IncomingCall:           true,
			DisconnectAlert:        true,
			AlertRepeatIntervalSec: 1800,
		}
		c.Notifications.SMTP = config.SMTPConfig{
			Enabled:                true,
			Host:                   "smtp.example.com",
			Port:                   587,
			Encryption:             config.SMTPEncryptionStartTLS,
			Username:               "bot@example.com",
			From:                   "bot@example.com",
			To:                     "global@example.com",
			IncomingSMS:            true,
			IncomingCall:           true,
			DisconnectAlert:        true,
			AlertRepeatIntervalSec: 600,
		}
	})
	upsert := func(id, imsi, smtpPush, smtpAlert, smtpTo, tgAlert string) config.LineConfig {
		l, err := cfgMgr.UpsertLine(config.LineConfig{
			ID:          id,
			Name:        "Line " + id,
			Enabled:     true,
			ICCID:       "894410000000000002" + id,
			IMSI:        imsi,
			SIPAccounts: []config.SIPAccount{{Username: "sim" + id, Password: "pw" + id}},
			Notifications: config.LineNotificationsConfig{
				Telegram: config.LineTelegramConfig{AlertMode: tgAlert},
				SMTP:     config.LineSMTPConfig{PushMode: smtpPush, AlertMode: smtpAlert, To: smtpTo},
			},
		})
		if err != nil {
			t.Fatal(err)
		}
		return l
	}

	line1 := upsert("1", "234103000000001", "global", "global", "", "global")
	line2 := upsert("2", "234103000000002", "custom", "custom", "custom@example.com", "off")
	line3 := upsert("3", "234103000000003", "both", "both", "extra@example.com", "off")
	line4 := upsert("4", "234103000000004", "custom", "custom", "", "off")
	line5 := upsert("5", "234103000000005", "off", "off", "ignored@example.com", "off")

	now := time.Date(2026, 12, 31, 9, 0, 0, 0, time.UTC)
	var tgSent []string
	var smtpSent []string
	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.nowFn = func() time.Time { return now }
	d.sendTelegramFn = func(tg config.TelegramConfig, _ string) {
		tgSent = append(tgSent, tg.ChatID)
	}
	d.sendSMTPFn = func(cfg config.SMTPConfig, subject, _ string) {
		smtpSent = append(smtpSent, cfg.To+"|"+subject)
	}
	reset := func() {
		tgSent = nil
		smtpSent = nil
	}

	// Startup sends to global Telegram + global SMTP.
	d.NotifyStartup(0)
	if len(tgSent) != 1 || len(smtpSent) != 1 || !strings.HasPrefix(smtpSent[0], "<global@example.com>|") {
		t.Fatalf("unexpected startup dispatches: tg=%v smtp=%v", tgSent, smtpSent)
	}
	reset()

	// SMS routing honors per-line SMTP PushMode.
	d.NotifyIncomingSMS(line1, "+100", "hello")
	d.NotifyIncomingSMS(line2, "+100", "hello")
	d.NotifyIncomingSMS(line3, "+100", "hello")
	d.NotifyIncomingSMS(line4, "+100", "hello")
	d.NotifyIncomingSMS(line5, "+100", "hello")
	gotSMTP := strings.Join(smtpSent, ";")
	if len(smtpSent) != 4 ||
		!strings.Contains(gotSMTP, "<custom@example.com>|") ||
		!strings.Contains(gotSMTP, "<extra@example.com>|") {
		t.Fatalf("unexpected SMS SMTP dispatches: %v", smtpSent)
	}
	reset()

	// Call routing honors per-line SMTP PushMode.
	d.NotifyIncomingCall(line2, "+200")
	if len(smtpSent) != 1 || !strings.HasPrefix(smtpSent[0], "<custom@example.com>|") {
		t.Fatalf("unexpected Call SMTP dispatches: %v", smtpSent)
	}
	reset()

	// Independent repeat intervals: SMTP=600s, Telegram=1800s on line1.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: line1.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	if len(tgSent) != 1 || len(smtpSent) != 1 {
		t.Fatalf("expected 1 initial alert on each channel, got tg=%v smtp=%v", tgSent, smtpSent)
	}
	reset()

	now = now.Add(600 * time.Second)
	d.CheckPendingAlerts()
	if len(tgSent) != 0 || len(smtpSent) != 1 || !strings.Contains(smtpSent[0], "Still Unrecovered") {
		t.Fatalf("expected only SMTP repeat at 600s, got tg=%v smtp=%v", tgSent, smtpSent)
	}
	reset()

	now = now.Add(1200 * time.Second) // t=1800s
	d.CheckPendingAlerts()
	if len(tgSent) != 1 || len(smtpSent) != 1 {
		t.Fatalf("expected both Telegram and SMTP repeats at 1800s, got tg=%v smtp=%v", tgSent, smtpSent)
	}
	reset()

	// SMTP DisconnectAlert=false master switch suppresses ALL SMTP alerts without affecting Telegram.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.SMTP.DisconnectAlert = false
	})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: line2.ID, Phase: supervisor.PhaseNoCard, ReasonCode: "no_card"})
	d.NotifyAPISMSFailure(APISMSFailureAlert{Line: &line2, HTTPStatus: 502, Reason: "fail"})
	d.ObserveLineStatus(supervisor.LineStatus{LineID: line1.ID, Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	if len(smtpSent) != 0 {
		t.Fatalf("SMTP master switch false leaked alerts: %v", smtpSent)
	}
	if len(tgSent) != 1 {
		t.Fatalf("expected Telegram recovery alert unaffected by SMTP master switch, got tg=%v", tgSent)
	}
	reset()

	// API SMS failure routes to custom SMTP target when master switch is back on.
	cfgMgr.UpdateGlobal(func(c *config.Config) {
		c.Notifications.SMTP.DisconnectAlert = true
	})
	d.NotifyAPISMSFailure(APISMSFailureAlert{Line: &line2, HTTPStatus: 502, Reason: fmt.Sprintf("err")})
	if len(smtpSent) != 1 || !strings.HasPrefix(smtpSent[0], "<custom@example.com>|") {
		t.Fatalf("unexpected API failure SMTP dispatches: %v", smtpSent)
	}
}

func TestSMTPAndTelegramIndependentAlertNoiseReduction(t *testing.T) {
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
			AlertNoiseMode:         config.AlertNoiseModeSuppress,
			AlertNoiseGraceSec:     30,
			AlertNoiseSilent:       true,
		}
		c.Notifications.SMTP = config.SMTPConfig{
			Enabled:                true,
			Host:                   "smtp.example.com",
			Port:                   587,
			Encryption:             config.SMTPEncryptionStartTLS,
			Username:               "bot@example.com",
			From:                   "bot@example.com",
			To:                     "global@example.com",
			DisconnectAlert:        true,
			AlertRepeatIntervalSec: 1800,
			AlertNoiseMode:         config.AlertNoiseModeRecoveryOnly,
			AlertNoiseGraceSec:     90,
		}
	})
	if _, err := cfgMgr.UpsertLine(config.LineConfig{
		ID:          "1",
		Name:        "Line 1",
		Enabled:     true,
		ICCID:       "8944100000000000031",
		IMSI:        "234104000000001",
		SIPAccounts: []config.SIPAccount{{Username: "sim1", Password: "pw1"}},
	}); err != nil {
		t.Fatal(err)
	}

	now := time.Date(2026, 12, 31, 11, 0, 0, 0, time.UTC)
	type tgEvent struct {
		text   string
		silent bool
	}
	var tgEvents []tgEvent
	var smtpEvents []string
	d := NewDispatcher(cfgMgr, slog.New(slog.NewTextHandler(io.Discard, nil)))
	d.nowFn = func() time.Time { return now }
	d.sendTelegramOptsFn = func(_ config.TelegramConfig, htmlText string, silent bool) {
		tgEvents = append(tgEvents, tgEvent{text: htmlText, silent: silent})
	}
	d.sendSMTPFn = func(_ config.SMTPConfig, subject, body string) {
		smtpEvents = append(smtpEvents, subject+"\n"+body)
	}
	reset := func() {
		tgEvents = nil
		smtpEvents = nil
	}

	// Incident 1: recovers at 45s -> Telegram (suppress 30s) emits alert+recovery (both audible);
	// SMTP (recovery_only 90s) emits 1 brief noise_recovery email.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card", ReasonText: "USB reset"})
	now = now.Add(35 * time.Second)
	d.CheckPendingAlerts()
	if len(tgEvents) != 1 || tgEvents[0].silent || len(smtpEvents) != 0 {
		t.Fatalf("at 35s expected only audible TG alert, got tg=%+v smtp=%+v", tgEvents, smtpEvents)
	}
	reset()

	now = now.Add(10 * time.Second) // t=45s
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	if len(tgEvents) != 1 || tgEvents[0].silent || !strings.Contains(tgEvents[0].text, "Line Recovered") {
		t.Fatalf("expected normal audible TG recovery, got %+v", tgEvents)
	}
	if len(smtpEvents) != 1 ||
		!strings.Contains(smtpEvents[0], "Briefly Disconnected & Recovered") ||
		!strings.Contains(smtpEvents[0], "45s") ||
		!strings.Contains(smtpEvents[0], "NO_CARD") ||
		!strings.Contains(smtpEvents[0], "USB reset") {
		t.Fatalf("expected SMTP noise_recovery with root cause, got %+v", smtpEvents)
	}
	reset()

	// Incident 2: recovers at 20s -> Telegram suppress emits 0, SMTP recovery_only emits 1 noise_recovery.
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseNoCard, ReasonCode: "no_card", ReasonText: "Blip"})
	now = now.Add(20 * time.Second)
	d.ObserveLineStatus(supervisor.LineStatus{LineID: "1", Phase: supervisor.PhaseRegistered, ReasonCode: "ok"})
	if len(tgEvents) != 0 {
		t.Fatalf("expected TG suppress to emit 0 messages at 20s, got %+v", tgEvents)
	}
	if len(smtpEvents) != 1 || !strings.Contains(smtpEvents[0], "Briefly Disconnected & Recovered") {
		t.Fatalf("expected SMTP noise_recovery at 20s, got %+v", smtpEvents)
	}
}
