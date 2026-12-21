package notify

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/zzzz0317/vowifigw/internal/config"
	"github.com/zzzz0317/vowifigw/internal/epdg/socks5"
)

// Dispatcher asynchronously delivers inbound SMS and incoming Call push alerts to Webhook & Telegram
// without ever blocking the IMS or SMS protocol workers.
type Dispatcher struct {
	cfgMgr *config.Manager
	client *http.Client
	logger *slog.Logger
}

func NewDispatcher(cfgMgr *config.Manager, logger *slog.Logger) *Dispatcher {
	if logger == nil {
		logger = slog.Default()
	}
	return &Dispatcher{
		cfgMgr: cfgMgr,
		client: &http.Client{Timeout: 8 * time.Second},
		logger: logger,
	}
}

func (d *Dispatcher) NotifyIncomingSMS(line config.LineConfig, sender, body string) {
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
	if nc.Telegram.Enabled && nc.Telegram.IncomingSMS && nc.Telegram.BotToken != "" && nc.Telegram.ChatID != "" {
		lineTag := line.Name
		if line.MSISDN != "" {
			lineTag += " (" + line.MSISDN + ")"
		}
		text := fmt.Sprintf("📩 *New VoWiFi SMS*\n*Line:* `%s`\n*From:* `%s`\n\n%s", lineTag, sender, body)
		go d.postTelegram(nc.Telegram, text)
	}
}

func (d *Dispatcher) NotifyIncomingCall(line config.LineConfig, caller string) {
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
	if nc.Telegram.Enabled && nc.Telegram.IncomingCall && nc.Telegram.BotToken != "" && nc.Telegram.ChatID != "" {
		lineTag := line.Name
		if line.MSISDN != "" {
			lineTag += " (" + line.MSISDN + ")"
		}
		text := fmt.Sprintf("📞 *Incoming VoWiFi Call*\n*Line:* `%s`\n*Caller:* `%s`", lineTag, caller)
		go d.postTelegram(nc.Telegram, text)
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
	endpoint, err := telegramSendURL(tg.APIURL, tg.BotToken)
	if err != nil {
		d.logger.Warn("telegram push failed", slog.String("err", err.Error()))
		return
	}
	raw, _ := json.Marshal(map[string]any{
		"chat_id":    tg.ChatID,
		"text":       text,
		"parse_mode": "Markdown",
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
