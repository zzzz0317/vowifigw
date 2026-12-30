package config

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestSensitiveConfigFieldsAreMaskedInJSON(t *testing.T) {
	wire := struct {
		Line          LineConfig          `json:"line"`
		Notifications NotificationsConfig `json:"notifications"`
	}{
		Line: LineConfig{
			ID:          "1",
			SIPAccounts: []SIPAccount{{Username: "alice", Password: "sip-secret-2026"}},
			WebRTC:      WebRTCLineSetup{Enabled: true, Username: "webrtc-1", Password: "webrtc-secret-2026"},
			Notifications: LineNotificationsConfig{
				Telegram: LineTelegramConfig{
					PushMode:  NotifyTargetBoth,
					AlertMode: NotifyTargetCustom,
					BotToken:  "line-telegram-token-2026",
					ChatID:    "54321",
				},
				SMTP: LineSMTPConfig{
					PushMode:  NotifyTargetCustom,
					AlertMode: NotifyTargetBoth,
					To:        "line@example.com",
				},
			},
		},
		Notifications: NotificationsConfig{
			Webhook: WebhookConfig{Enabled: true, URL: "https://example.com/hook", Secret: "webhook-secret-2026"},
			Telegram: TelegramConfig{
				Enabled:  true,
				BotToken: "telegram-token-2026",
				APIURL:   "https://telegram.example.com",
				Proxy: SOCKS5Config{
					Enabled:  true,
					Address:  "127.0.0.1:1080",
					Username: "tgproxy",
					Password: "telegram-proxy-secret-2026",
				},
				ChatID:                 "12345",
				DisconnectAlert:        true,
				AlertRepeatIntervalSec: 1800,
			},
			SMTP: SMTPConfig{
				Enabled:    true,
				Host:       "smtp.example.com",
				Port:       465,
				Encryption: SMTPEncryptionTLS,
				Username:   "smtpuser@example.com",
				Password:   "smtp-secret-2026",
				From:       "VoWiFiGW <smtpuser@example.com>",
				To:         "alerts@example.com",
				Proxy: SOCKS5Config{
					Enabled:  true,
					Address:  "127.0.0.1:1080",
					Username: "smtpproxy",
					Password: "smtp-proxy-secret-2026",
				},
				DisconnectAlert:        true,
				AlertRepeatIntervalSec: 1800,
			},
		},
	}
	raw, err := json.Marshal(wire)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{
		"webrtc-secret-2026",
		"telegram-token-2026",
		"line-telegram-token-2026",
		"telegram-proxy-secret-2026",
		"smtp-secret-2026",
		"smtp-proxy-secret-2026",
	} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("JSON leaked %q: %s", secret, raw)
		}
	}

	var decoded struct {
		Line struct {
			SIPAccounts   []map[string]any `json:"sip_accounts"`
			WebRTC        map[string]any   `json:"webrtc"`
			Notifications struct {
				Telegram map[string]any `json:"telegram"`
				SMTP     map[string]any `json:"smtp"`
			} `json:"notifications"`
		} `json:"line"`
		Notifications struct {
			Webhook  map[string]any `json:"webhook"`
			Telegram map[string]any `json:"telegram"`
			SMTP     map[string]any `json:"smtp"`
		} `json:"notifications"`
	}
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.Line.SIPAccounts[0]["password"] != "sip-secret-2026" {
		t.Fatalf("SIP account response password = %#v, want sip-secret-2026", decoded.Line.SIPAccounts[0]["password"])
	}
	if decoded.Line.SIPAccounts[0]["has_password"] != true {
		t.Fatal("SIP account response lacks has_password=true")
	}
	if _, exists := decoded.Line.WebRTC["password"]; exists {
		t.Fatal("WebRTC response includes password field")
	}
	if decoded.Line.WebRTC["has_password"] != true {
		t.Fatal("WebRTC response lacks has_password=true")
	}
	if _, exists := decoded.Line.Notifications.Telegram["bot_token"]; exists {
		t.Fatal("line telegram response includes bot_token field")
	}
	if _, exists := decoded.Line.Notifications.Telegram["clear_token"]; exists {
		t.Fatal("line telegram response includes clear_token field")
	}
	if decoded.Line.Notifications.Telegram["has_token"] != true {
		t.Fatal("line telegram response lacks has_token=true")
	}
	if decoded.Line.Notifications.Telegram["push_mode"] != NotifyTargetBoth ||
		decoded.Line.Notifications.Telegram["alert_mode"] != NotifyTargetCustom ||
		decoded.Line.Notifications.Telegram["chat_id"] != "54321" {
		t.Fatalf("unexpected line telegram response fields: %#v", decoded.Line.Notifications.Telegram)
	}
	if decoded.Notifications.Webhook["secret"] != "webhook-secret-2026" {
		t.Fatalf("webhook response secret = %#v, want webhook-secret-2026", decoded.Notifications.Webhook["secret"])
	}
	if decoded.Notifications.Webhook["has_secret"] != true {
		t.Fatal("webhook response lacks has_secret=true")
	}
	if _, exists := decoded.Notifications.Telegram["bot_token"]; exists {
		t.Fatal("telegram response includes bot_token field")
	}
	if decoded.Notifications.Telegram["has_token"] != true {
		t.Fatal("telegram response lacks has_token=true")
	}
	if decoded.Notifications.Telegram["api_url"] != "https://telegram.example.com" {
		t.Fatalf("telegram api_url missing from response: %#v", decoded.Notifications.Telegram)
	}
	if decoded.Notifications.Telegram["disconnect_alert"] != true {
		t.Fatalf("telegram disconnect_alert missing or false: %#v", decoded.Notifications.Telegram)
	}
	if decoded.Notifications.Telegram["alert_repeat_interval_sec"] != float64(1800) {
		t.Fatalf("telegram alert_repeat_interval_sec = %#v, want 1800", decoded.Notifications.Telegram["alert_repeat_interval_sec"])
	}
	tgProxy, ok := decoded.Notifications.Telegram["proxy"].(map[string]any)
	if !ok {
		t.Fatalf("telegram proxy missing from response: %#v", decoded.Notifications.Telegram)
	}
	if _, exists := tgProxy["password"]; exists {
		t.Fatal("telegram proxy response includes password field")
	}
	if tgProxy["has_password"] != true {
		t.Fatal("telegram proxy response lacks has_password=true")
	}
	if _, exists := decoded.Notifications.SMTP["password"]; exists {
		t.Fatal("smtp response includes password field")
	}
	if decoded.Notifications.SMTP["has_password"] != true {
		t.Fatal("smtp response lacks has_password=true")
	}
	smtpProxy, ok := decoded.Notifications.SMTP["proxy"].(map[string]any)
	if !ok {
		t.Fatalf("smtp proxy missing from response: %#v", decoded.Notifications.SMTP)
	}
	if _, exists := smtpProxy["password"]; exists {
		t.Fatal("smtp proxy response includes password field")
	}
	if smtpProxy["has_password"] != true {
		t.Fatal("smtp proxy response lacks has_password=true")
	}
	if decoded.Line.Notifications.SMTP["push_mode"] != NotifyTargetCustom ||
		decoded.Line.Notifications.SMTP["alert_mode"] != NotifyTargetBoth ||
		decoded.Line.Notifications.SMTP["to"] != "line@example.com" {
		t.Fatalf("unexpected line smtp response fields: %#v", decoded.Line.Notifications.SMTP)
	}
}
