package notify

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/socks5"
)

type smtpPlainAuth struct {
	username string
	password string
}

func (a smtpPlainAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	resp := []byte("\x00" + a.username + "\x00" + a.password)
	return "PLAIN", resp, nil
}

func (a smtpPlainAuth) Next(_ []byte, more bool) ([]byte, error) {
	if more {
		return nil, errors.New("unexpected SMTP PLAIN challenge")
	}
	return nil, nil
}

type smtpLoginAuth struct {
	username string
	password string
}

func (a smtpLoginAuth) Start(_ *smtp.ServerInfo) (string, []byte, error) {
	return "LOGIN", nil, nil
}

func (a smtpLoginAuth) Next(fromServer []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	prompt := strings.ToLower(string(fromServer))
	if strings.Contains(prompt, "user") {
		return []byte(a.username), nil
	}
	if strings.Contains(prompt, "pass") {
		return []byte(a.password), nil
	}
	return nil, fmt.Errorf("unexpected SMTP LOGIN challenge: %q", string(fromServer))
}

func formatLineLabelPlain(l config.LineConfig) string {
	label := strings.TrimSpace(l.Name)
	if label == "" {
		label = "Line #" + l.ID
	}
	if l.MSISDN != "" {
		label += " (" + l.MSISDN + ")"
	}
	return label
}

func formatStartupEmail(lang string, enabledLines []config.LineConfig) (string, string) {
	zh := lang == "zh-CN"
	var b strings.Builder
	var subject string
	if zh {
		subject = "[VoWiFiGW] 网关正在启动"
		fmt.Fprintf(&b, "VoWiFiGW 正在启动\n启用线路: %d\n", len(enabledLines))
	} else {
		subject = "[VoWiFiGW] Gateway Starting"
		fmt.Fprintf(&b, "VoWiFiGW Starting\nEnabled lines: %d\n", len(enabledLines))
	}
	for _, l := range enabledLines {
		fmt.Fprintf(&b, "- %s\n", formatLineLabelPlain(l))
	}
	return subject, strings.TrimRight(b.String(), "\n")
}

func formatAlertEmail(kind, lang string, ls *lineAlertState, downtime time.Duration) (string, string) {
	zh := lang == "zh-CN"
	lineLabel := formatAlertLineLabel(ls)
	var subject string
	var b strings.Builder

	switch kind {
	case "recovery":
		dur := downtime.Truncate(time.Second).String()
		if zh {
			subject = fmt.Sprintf("[VoWiFiGW] 线路已恢复上线 - %s", lineLabel)
			fmt.Fprintf(&b, "VoWiFi 线路已恢复上线\n线路: %s\n状态: OK\n中断时长: %s", lineLabel, dur)
		} else {
			subject = fmt.Sprintf("[VoWiFiGW] Line Recovered - %s", lineLabel)
			fmt.Fprintf(&b, "VoWiFi Line Recovered\nLine: %s\nState: OK\nDowntime: %s", lineLabel, dur)
		}
	case "noise_recovery":
		dur := downtime.Truncate(time.Second).String()
		statusLabel, reason := alertFaultSummary(ls)
		if zh {
			subject = fmt.Sprintf("[VoWiFiGW] 线路短时中断已自动恢复 - %s", lineLabel)
			fmt.Fprintf(&b, "VoWiFi 线路短时中断已自动恢复\n线路: %s\n状态: OK\n中断时长: %s\n原状态: %s\n原因: %s", lineLabel, dur, statusLabel, reason)
		} else {
			subject = fmt.Sprintf("[VoWiFiGW] Line Briefly Disconnected & Recovered - %s", lineLabel)
			fmt.Fprintf(&b, "VoWiFi Line Briefly Disconnected & Recovered\nLine: %s\nState: OK\nDowntime: %s\nPrevious State: %s\nReason: %s", lineLabel, dur, statusLabel, reason)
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
		dur := downtime.Truncate(time.Second).String()
		if zh {
			subject = fmt.Sprintf("[VoWiFiGW] 线路持续未恢复提醒 - %s", lineLabel)
			fmt.Fprintf(&b, "VoWiFi 线路持续未恢复提醒\n线路: %s\n状态: %s\n已持续: %s\n原因: %s", lineLabel, statusLabel, dur, reason)
		} else {
			subject = fmt.Sprintf("[VoWiFiGW] Line Still Unrecovered - %s", lineLabel)
			fmt.Fprintf(&b, "VoWiFi Line Still Unrecovered\nLine: %s\nState: %s\nDuration: %s\nReason: %s", lineLabel, statusLabel, dur, reason)
		}
	default: // "alert"
		statusLabel, reason := alertFaultSummary(ls)
		if zh {
			subject = fmt.Sprintf("[VoWiFiGW] 线路断线/异常告警 - %s", lineLabel)
			fmt.Fprintf(&b, "VoWiFi 线路断线/异常告警\n线路: %s\n状态: %s\n原因: %s", lineLabel, statusLabel, reason)
		} else {
			subject = fmt.Sprintf("[VoWiFiGW] Line Disconnect / Fault - %s", lineLabel)
			fmt.Fprintf(&b, "VoWiFi Line Disconnect / Fault Alert\nLine: %s\nState: %s\nReason: %s", lineLabel, statusLabel, reason)
		}
	}
	if ls.imsi != "" {
		fmt.Fprintf(&b, "\nIMSI: %s", ls.imsi)
	}
	return subject, b.String()
}

func formatAPISMSFailureEmail(lang string, info APISMSFailureAlert) (string, string) {
	zh := lang == "zh-CN"
	var subject string
	var b strings.Builder
	if zh {
		subject = "[VoWiFiGW] API 短信发送失败告警"
		b.WriteString("VoWiFi API 短信发送失败告警")
	} else {
		subject = "[VoWiFiGW] API SMS Send Failed"
		b.WriteString("VoWiFi API SMS Send Failed")
	}

	if info.Line != nil {
		label := formatLineLabelPlain(*info.Line)
		subject += " - " + label
		if zh {
			fmt.Fprintf(&b, "\n线路: %s", label)
		} else {
			fmt.Fprintf(&b, "\nLine: %s", label)
		}
	}

	imsi := strings.TrimSpace(info.IMSI)
	if imsi == "" && info.Line != nil {
		imsi = strings.TrimSpace(info.Line.IMSI)
	}
	if imsi != "" {
		fmt.Fprintf(&b, "\nIMSI: %s", imsi)
	}

	if to := strings.TrimSpace(info.To); to != "" {
		if zh {
			fmt.Fprintf(&b, "\n目标号码: %s", to)
		} else {
			fmt.Fprintf(&b, "\nTo: %s", to)
		}
	}

	if info.HTTPStatus > 0 {
		if zh {
			fmt.Fprintf(&b, "\n状态码: HTTP %d", info.HTTPStatus)
		} else {
			fmt.Fprintf(&b, "\nStatus: HTTP %d", info.HTTPStatus)
		}
	} else {
		if zh {
			b.WriteString("\n阶段: 短信中心回执拒绝 (RP-ERROR)")
		} else {
			b.WriteString("\nStage: SMSC Submit Report (RP-ERROR)")
		}
	}

	reason := strings.TrimSpace(info.Reason)
	if reason == "" {
		reason = "unknown error"
	}
	if zh {
		fmt.Fprintf(&b, "\n原因: %s", reason)
	} else {
		fmt.Fprintf(&b, "\nReason: %s", reason)
	}

	if strings.TrimSpace(info.Body) != "" {
		preview := truncateRunes(info.Body, 200)
		if zh {
			fmt.Fprintf(&b, "\n内容: %s", preview)
		} else {
			fmt.Fprintf(&b, "\nContent: %s", preview)
		}
	}

	return subject, b.String()
}

func formatIncomingSMSEmail(lang string, line config.LineConfig, sender, bodyText string) (string, string) {
	zh := lang == "zh-CN"
	label := formatLineLabelPlain(line)
	if zh {
		subject := fmt.Sprintf("[VoWiFiGW] 新短信 - %s (来自 %s)", label, sender)
		body := fmt.Sprintf("新 VoWiFi 短信\n线路: %s\n发件人: %s\n\n%s", label, sender, bodyText)
		return subject, body
	}
	subject := fmt.Sprintf("[VoWiFiGW] New SMS - %s (from %s)", label, sender)
	body := fmt.Sprintf("New VoWiFi SMS\nLine: %s\nFrom: %s\n\n%s", label, sender, bodyText)
	return subject, body
}

func formatIncomingCallEmail(lang string, line config.LineConfig, caller string) (string, string) {
	zh := lang == "zh-CN"
	label := formatLineLabelPlain(line)
	if zh {
		subject := fmt.Sprintf("[VoWiFiGW] 来电提醒 - %s (来自 %s)", label, caller)
		body := fmt.Sprintf("VoWiFi 来电提醒\n线路: %s\n主叫号码: %s", label, caller)
		return subject, body
	}
	subject := fmt.Sprintf("[VoWiFiGW] Incoming Call - %s (from %s)", label, caller)
	body := fmt.Sprintf("Incoming VoWiFi Call\nLine: %s\nCaller: %s", label, caller)
	return subject, body
}

func formatTestSMTPEmail(lang string) (string, string) {
	if lang == "zh-CN" {
		return "[VoWiFiGW] SMTP 测试邮件", "这是一封来自 VoWiFiGW 的 SMTP 测试邮件。\n如果你收到此邮件，说明当前 SMTP 服务器配置工作正常。"
	}
	return "[VoWiFiGW] SMTP Test Email", "This is a test email from VoWiFiGW.\nIf you received this message, your SMTP settings are working properly."
}

func randomMessageIDToken() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

func wrapBase64CRLF(encoded string) string {
	const lineLen = 76
	if len(encoded) == 0 {
		return ""
	}
	var b strings.Builder
	b.Grow(len(encoded) + (len(encoded)/lineLen+1)*2)
	for i := 0; i < len(encoded); i += lineLen {
		end := i + lineLen
		if end > len(encoded) {
			end = len(encoded)
		}
		b.WriteString(encoded[i:end])
		b.WriteString("\r\n")
	}
	return b.String()
}

func buildMIMEMessage(from mail.Address, to []mail.Address, subject, body string, now time.Time) []byte {
	cleanSubject := strings.ReplaceAll(strings.ReplaceAll(subject, "\r", " "), "\n", " ")
	encodedSubject := mime.QEncoding.Encode("utf-8", cleanSubject)

	toParts := make([]string, len(to))
	for i, a := range to {
		toParts[i] = a.String()
	}

	domain := "vowifigw.local"
	if at := strings.LastIndex(from.Address, "@"); at >= 0 && at+1 < len(from.Address) {
		domain = from.Address[at+1:]
	}
	msgID := fmt.Sprintf("<%s.%d@%s>", randomMessageIDToken(), now.UnixNano(), domain)

	normBody := strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n")
	b64Body := wrapBase64CRLF(base64.StdEncoding.EncodeToString([]byte(normBody)))

	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from.String())
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(toParts, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", encodedSubject)
	fmt.Fprintf(&b, "Date: %s\r\n", now.UTC().Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: %s\r\n", msgID)
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=\"UTF-8\"\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	b.WriteString("\r\n")
	b.WriteString(b64Body)
	return []byte(b.String())
}

func redactSMTPSecrets(message, smtpPass, proxyPass string) string {
	if smtpPass != "" {
		message = strings.ReplaceAll(message, smtpPass, "[redacted]")
	}
	if proxyPass != "" {
		message = strings.ReplaceAll(message, proxyPass, "[redacted]")
	}
	return message
}

func authSupportsMechanism(param, want string) bool {
	want = strings.ToUpper(want)
	for _, field := range strings.Fields(param) {
		if strings.ToUpper(field) == want {
			return true
		}
	}
	return false
}

func (d *Dispatcher) postSMTPMessage(cfg config.SMTPConfig, subject, body string) {
	if err := d.sendSMTPEmail(context.Background(), cfg, subject, body); err != nil {
		d.logger.Warn("smtp push failed",
			slog.String("host", cfg.Host),
			slog.Int("port", cfg.Port),
			slog.String("err", err.Error()),
		)
	}
}

// SendTestEmail validates and sends a test email using the provided SMTP configuration.
func (d *Dispatcher) SendTestEmail(ctx context.Context, cfg config.SMTPConfig, lang string) error {
	subject, body := formatTestSMTPEmail(config.NormalizeLanguage(lang))
	return d.sendSMTPEmail(ctx, cfg, subject, body)
}

func (d *Dispatcher) sendSMTPEmail(ctx context.Context, cfg config.SMTPConfig, subject, body string) error {
	host := strings.TrimSpace(cfg.Host)
	if host == "" {
		return fmt.Errorf("smtp host is empty")
	}
	if err := config.ValidateSMTPHost(host); err != nil {
		return err
	}
	port := cfg.Port
	if port < 1 || port > 65535 {
		port = config.DefaultSMTPPort
	}
	from, err := config.ParseSMTPFrom(cfg.From, cfg.Username)
	if err != nil {
		return err
	}
	recipients, err := config.ParseSMTPRecipients(cfg.To)
	if err != nil {
		return err
	}
	if len(recipients) == 0 {
		return fmt.Errorf("smtp recipient address is empty")
	}

	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.Now().Add(12 * time.Second)
	var cancel context.CancelFunc
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	} else {
		ctx, cancel = context.WithTimeout(ctx, 12*time.Second)
		defer cancel()
	}

	hostName := strings.Trim(host, "[]")
	addr := net.JoinHostPort(hostName, strconv.Itoa(port))

	var conn net.Conn
	if cfg.Proxy.Enabled {
		proxyCfg := cfg.Proxy
		config.NormalizeSOCKS5(&proxyCfg)
		conn, err = socks5.DialTCP(ctx, socks5.FromConfig(proxyCfg), addr)
	} else {
		var dialer net.Dialer
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
	}
	defer conn.Close()
	_ = conn.SetDeadline(deadline)

	enc := config.NormalizeSMTPEncryption(cfg.Encryption)
	tlsCfg := &tls.Config{
		ServerName: hostName,
		MinVersion: tls.VersionTLS12,
		RootCAs:    d.smtpRootCAs,
	}

	var client *smtp.Client
	switch enc {
	case config.SMTPEncryptionTLS:
		tlsConn := tls.Client(conn, tlsCfg)
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
		}
		client, err = smtp.NewClient(tlsConn, hostName)
	case config.SMTPEncryptionStartTLS:
		client, err = smtp.NewClient(conn, hostName)
		if err == nil {
			if ok, _ := client.Extension("STARTTLS"); !ok {
				_ = client.Close()
				return fmt.Errorf("smtp server does not support STARTTLS")
			}
			if err = client.StartTLS(tlsCfg); err != nil {
				_ = client.Close()
			}
		}
	default: // SMTPEncryptionNone
		client, err = smtp.NewClient(conn, hostName)
	}
	if err != nil {
		return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
	}
	defer func() {
		_ = client.Close()
	}()

	username := strings.TrimSpace(cfg.Username)
	if username != "" {
		authOK, authParam := client.Extension("AUTH")
		if !authOK {
			return fmt.Errorf("smtp server does not advertise AUTH")
		}
		var auth smtp.Auth
		if authSupportsMechanism(authParam, "LOGIN") && !authSupportsMechanism(authParam, "PLAIN") {
			auth = smtpLoginAuth{username: username, password: cfg.Password}
		} else {
			auth = smtpPlainAuth{username: username, password: cfg.Password}
		}
		if err := client.Auth(auth); err != nil {
			return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
		}
	}

	if err := client.Mail(from.Address); err != nil {
		return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
	}
	for _, rcpt := range recipients {
		if err := client.Rcpt(rcpt.Address); err != nil {
			return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
		}
	}
	wc, err := client.Data()
	if err != nil {
		return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
	}
	msg := buildMIMEMessage(*from, recipients, subject, body, d.now())
	if _, err := wc.Write(msg); err != nil {
		_ = wc.Close()
		return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
	}
	if err := wc.Close(); err != nil {
		return errors.New(redactSMTPSecrets(err.Error(), cfg.Password, cfg.Proxy.Password))
	}
	_ = client.Quit()
	return nil
}
