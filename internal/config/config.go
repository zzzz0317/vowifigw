package config

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// ErrInvalidSIPAccount marks a SIP account configuration rejected by policy.
var ErrInvalidSIPAccount = errors.New("config: invalid SIP account")

// ErrInvalidLineIdentity marks a SIM line configuration missing required ICCID or IMSI identity.
var ErrInvalidLineIdentity = errors.New("config: invalid SIM line identity")

// ErrInvalidSMTPRecipient marks a per-line or global SMTP recipient list that cannot be parsed.
var ErrInvalidSMTPRecipient = errors.New("config: invalid SMTP recipient")

// ErrInvalidSMTPConfig marks an invalid global SMTP configuration.
var ErrInvalidSMTPConfig = errors.New("config: invalid SMTP configuration")

// DefaultSMTPPort is the default SMTP submission port (STARTTLS).
const DefaultSMTPPort = 587

// Supported SMTP transport encryption modes.
const (
	SMTPEncryptionStartTLS = "starttls"
	SMTPEncryptionTLS      = "tls"
	SMTPEncryptionNone     = "none"
)

// DefaultTelegramAPIURL is the public Telegram Bot API base URL.
const DefaultTelegramAPIURL = "https://api.telegram.org"

// DefaultTelegramAlertRepeatSec is the default repeat reminder interval (in seconds)
// while a line remains offline or faulted.
const DefaultTelegramAlertRepeatSec = 1800

// DefaultAlertNoiseGraceSec is the default debounce window (in seconds) used
// when alert noise reduction is enabled.
const DefaultAlertNoiseGraceSec = 60

// MinAlertNoiseGraceSec is the minimum allowed debounce window (in seconds)
// when alert noise reduction is enabled.
const MinAlertNoiseGraceSec = 1

// NormalizeAlertNoiseGraceSec normalizes a configured noise-reduction grace
// period: values below MinAlertNoiseGraceSec (non-positive) fall back to
// DefaultAlertNoiseGraceSec (60s).
func NormalizeAlertNoiseGraceSec(sec int) int {
	if sec < MinAlertNoiseGraceSec {
		return DefaultAlertNoiseGraceSec
	}
	return sec
}

// Supported alert noise-reduction modes for Telegram and SMTP disconnect alerts.
const (
	AlertNoiseModeOff          = "off"
	AlertNoiseModeSuppress     = "suppress"
	AlertNoiseModeRecoveryOnly = "recovery_only"
)

// NormalizeAlertNoiseMode canonicalizes an alert noise-reduction mode.
// Empty or unrecognized values fall back to AlertNoiseModeOff.
func NormalizeAlertNoiseMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case AlertNoiseModeSuppress:
		return AlertNoiseModeSuppress
	case AlertNoiseModeRecoveryOnly:
		return AlertNoiseModeRecoveryOnly
	case AlertNoiseModeOff, "":
		return AlertNoiseModeOff
	default:
		return AlertNoiseModeOff
	}
}

// IsSupportedAlertNoiseMode reports whether raw names a supported alert noise-reduction mode.
func IsSupportedAlertNoiseMode(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", AlertNoiseModeOff, AlertNoiseModeSuppress, AlertNoiseModeRecoveryOnly:
		return true
	default:
		return false
	}
}

// DefaultLanguage is the default console/API language when none is configured.
const DefaultLanguage = "en"

// NotifyTargetMode values control whether per-line notifications/alerts go to
// the global default target, the line's dedicated target, both, or neither.
const (
	NotifyTargetGlobal = "global"
	NotifyTargetCustom = "custom"
	NotifyTargetBoth   = "both"
	NotifyTargetOff    = "off"
)

// NormalizeNotifyTargetMode canonicalizes a per-line notification target mode.
// Empty or unrecognized values fall back to NotifyTargetGlobal.
func NormalizeNotifyTargetMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case NotifyTargetGlobal:
		return NotifyTargetGlobal
	case NotifyTargetCustom:
		return NotifyTargetCustom
	case NotifyTargetBoth:
		return NotifyTargetBoth
	case NotifyTargetOff:
		return NotifyTargetOff
	default:
		return NotifyTargetGlobal
	}
}

// Config represents the global gateway configuration and provisioned SIM lines.
type Config struct {
	Language      string              `yaml:"language" json:"language"`
	Server        ServerConfig        `yaml:"server" json:"server"`
	HAL           HALConfig           `yaml:"hal" json:"hal"`
	EPDG          EPDGConfig          `yaml:"epdg" json:"epdg"`
	SIP           SIPGlobalConfig     `yaml:"sip" json:"sip"`
	Notifications NotificationsConfig `yaml:"notifications" json:"notifications"`
	Logging       LoggingConfig       `yaml:"logging" json:"logging"`
	Lines         []LineConfig        `yaml:"lines,omitempty" json:"lines"`
}

type ServerConfig struct {
	Listen           string     `yaml:"listen" json:"listen"`
	DataDir          string     `yaml:"data_dir" json:"data_dir"`
	AdvertiseAddress string     `yaml:"advertise_address" json:"advertise_address"`
	TLS              TLSConfig  `yaml:"tls" json:"tls"`
	Auth             AuthConfig `yaml:"auth" json:"auth"`
}

// AuthConfig configures the management console login. PasswordHash is a
// self-describing PBKDF2-HMAC-SHA256 hash; plaintext passwords are never
// persisted.
type AuthConfig struct {
	Username     string        `yaml:"username" json:"username"`
	PasswordHash string        `yaml:"password_hash,omitempty" json:"-"`
	SessionTTL   time.Duration `yaml:"session_ttl" json:"session_ttl"`
}

type TLSConfig struct {
	Enabled        bool   `yaml:"enabled" json:"enabled"`
	AutoSelfSigned bool   `yaml:"auto_self_signed" json:"auto_self_signed"`
	Domain         string `yaml:"domain" json:"domain"`
	CertFile       string `yaml:"cert_file" json:"cert_file"`
	KeyFile        string `yaml:"key_file" json:"key_file"`
}

type HALConfig struct {
	Driver              string        `yaml:"driver" json:"driver"` // "ccid" | "pcsc" | "auto"
	HotplugPollInterval time.Duration `yaml:"hotplug_poll_interval" json:"hotplug_poll_interval"`
	APDUTimeout         time.Duration `yaml:"apdu_timeout" json:"apdu_timeout"`
	MinPINRetries       int           `yaml:"min_pin_retries" json:"min_pin_retries"`
	ESIM                ESIMConfig    `yaml:"esim" json:"esim"`
}

type ESIMConfig struct {
	LPACBin                  string        `yaml:"lpac_bin" json:"lpac_bin"`
	DownloadTimeout          time.Duration `yaml:"download_timeout" json:"download_timeout"`
	AutoProcessNotifications bool          `yaml:"auto_process_notifications" json:"auto_process_notifications"`
}

type SOCKS5Config struct {
	Enabled       bool   `yaml:"enabled" json:"enabled"`
	Address       string `yaml:"address" json:"address"` // host:port, e.g. "127.0.0.1:1080" or "[2001:db8::1]:1080"
	Username      string `yaml:"username,omitempty" json:"username,omitempty"`
	Password      string `yaml:"password,omitempty" json:"-"`                      // Never serialized in API GET responses
	HasPassword   bool   `yaml:"-" json:"has_password"`                            // Populated for WebUI
	RemoteDNS     string `yaml:"remote_dns,omitempty" json:"remote_dns,omitempty"` // Optional host[:port], e.g. "8.8.8.8:53"
	IPFamily      string `yaml:"ip_family,omitempty" json:"ip_family,omitempty"`   // "prefer_ipv4" (default) | "prefer_ipv6" | "ipv4_only" | "ipv6_only"
	ClearPassword bool   `yaml:"-" json:"-"`                                       // Transient mutation flag for clearing saved password
}

type EPDGConfig struct {
	IKERekeyInterval     time.Duration `yaml:"ike_rekey_interval" json:"ike_rekey_interval"`
	ESPRekeyInterval     time.Duration `yaml:"esp_rekey_interval" json:"esp_rekey_interval"`
	NATKeepaliveInterval time.Duration `yaml:"nat_keepalive_interval" json:"nat_keepalive_interval"`
	DPDInterval          time.Duration `yaml:"dpd_interval" json:"dpd_interval"`
	DPDMaxRetries        int           `yaml:"dpd_max_retries" json:"dpd_max_retries"`
	TunMTU               int           `yaml:"tun_mtu" json:"tun_mtu"`
	SOCKS5               SOCKS5Config  `yaml:"socks5,omitempty" json:"socks5"`
	Retry                RetryConfig   `yaml:"retry" json:"retry"`
}

type RetryConfig struct {
	MaxAttempts        int           `yaml:"max_attempts" json:"max_attempts"`
	BaseInterval       time.Duration `yaml:"base_interval" json:"base_interval"`
	MaxInterval        time.Duration `yaml:"max_interval" json:"max_interval"`
	AutoRecoverNetwork bool          `yaml:"auto_recover_network" json:"auto_recover_network"`
}

type SIPGlobalConfig struct {
	RoutingMode      string        `yaml:"routing_mode" json:"routing_mode"` // "account" | "port_block" | "both"
	ListenUDP        string        `yaml:"listen_udp" json:"listen_udp"`
	ListenTCP        string        `yaml:"listen_tcp" json:"listen_tcp"`
	ListenTLS        string        `yaml:"listen_tls" json:"listen_tls"`
	RTPPortStart     int           `yaml:"rtp_port_start" json:"rtp_port_start"`
	RTPPortEnd       int           `yaml:"rtp_port_end" json:"rtp_port_end"`
	RingTimeout      time.Duration `yaml:"ring_timeout" json:"ring_timeout"`
	DefaultUserAgent string        `yaml:"default_user_agent" json:"default_user_agent"`
}

type NotificationsConfig struct {
	Webhook  WebhookConfig  `yaml:"webhook" json:"webhook"`
	SMSAPI   SMSAPIConfig   `yaml:"sms_api" json:"sms_api"`
	RSS      RSSConfig      `yaml:"rss" json:"rss"`
	Telegram TelegramConfig `yaml:"telegram" json:"telegram"`
	SMTP     SMTPConfig     `yaml:"smtp" json:"smtp"`
}

type SMSAPIConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Token   string `yaml:"token" json:"token"`
}

type RSSConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Token   string `yaml:"token" json:"token"`
	SMS     bool   `yaml:"sms" json:"sms"`
	Calls   bool   `yaml:"calls" json:"calls"`
	Status  bool   `yaml:"status" json:"status"`
}

type WebhookConfig struct {
	Enabled      bool   `yaml:"enabled" json:"enabled"`
	URL          string `yaml:"url" json:"url"`
	Secret       string `yaml:"secret" json:"secret"`
	HasSecret    bool   `yaml:"-" json:"has_secret"`
	ClearSecret  bool   `yaml:"-" json:"clear_secret"`
	IncomingSMS  bool   `yaml:"incoming_sms" json:"incoming_sms"`
	IncomingCall bool   `yaml:"incoming_call" json:"incoming_call"`
}

type TelegramConfig struct {
	Enabled                bool         `yaml:"enabled" json:"enabled"`
	BotToken               string       `yaml:"bot_token" json:"bot_token"`
	HasToken               bool         `yaml:"-" json:"has_token"`
	ClearToken             bool         `yaml:"-" json:"clear_token"`
	APIURL                 string       `yaml:"api_url,omitempty" json:"api_url"`
	Proxy                  SOCKS5Config `yaml:"proxy,omitempty" json:"proxy"`
	ChatID                 string       `yaml:"chat_id" json:"chat_id"`
	IncomingSMS            bool         `yaml:"incoming_sms" json:"incoming_sms"`
	IncomingCall           bool         `yaml:"incoming_call" json:"incoming_call"`
	DisconnectAlert        bool         `yaml:"disconnect_alert" json:"disconnect_alert"`
	AlertRepeatIntervalSec int          `yaml:"alert_repeat_interval_sec" json:"alert_repeat_interval_sec"`
	AlertNoiseMode         string       `yaml:"alert_noise_mode" json:"alert_noise_mode"`
	AlertNoiseGraceSec     int          `yaml:"alert_noise_grace_sec" json:"alert_noise_grace_sec"`
	AlertNoiseSilent       bool         `yaml:"alert_noise_silent" json:"alert_noise_silent"`
}

// MarshalJSON serializes webhook settings including secret for authenticated
// settings views (the WebUI masks it when unfocused).
func (w WebhookConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Enabled      bool   `json:"enabled"`
		URL          string `json:"url"`
		Secret       string `json:"secret"`
		HasSecret    bool   `json:"has_secret"`
		IncomingSMS  bool   `json:"incoming_sms"`
		IncomingCall bool   `json:"incoming_call"`
	}{
		Enabled:      w.Enabled,
		URL:          w.URL,
		Secret:       w.Secret,
		HasSecret:    w.HasSecret || w.Secret != "",
		IncomingSMS:  w.IncomingSMS,
		IncomingCall: w.IncomingCall,
	})
}

// MarshalJSON keeps the Telegram bot token write-only in API responses.
func (t TelegramConfig) MarshalJSON() ([]byte, error) {
	proxy := t.Proxy
	proxy.HasPassword = proxy.HasPassword || proxy.Password != ""
	return json.Marshal(struct {
		Enabled                bool         `json:"enabled"`
		HasToken               bool         `json:"has_token"`
		APIURL                 string       `json:"api_url"`
		Proxy                  SOCKS5Config `json:"proxy"`
		ChatID                 string       `json:"chat_id"`
		IncomingSMS            bool         `json:"incoming_sms"`
		IncomingCall           bool         `json:"incoming_call"`
		DisconnectAlert        bool         `json:"disconnect_alert"`
		AlertRepeatIntervalSec int          `json:"alert_repeat_interval_sec"`
		AlertNoiseMode         string       `json:"alert_noise_mode"`
		AlertNoiseGraceSec     int          `json:"alert_noise_grace_sec"`
		AlertNoiseSilent       bool         `json:"alert_noise_silent"`
	}{
		Enabled:                t.Enabled,
		HasToken:               t.HasToken || t.BotToken != "",
		APIURL:                 t.APIURL,
		Proxy:                  proxy,
		ChatID:                 t.ChatID,
		IncomingSMS:            t.IncomingSMS,
		IncomingCall:           t.IncomingCall,
		DisconnectAlert:        t.DisconnectAlert,
		AlertRepeatIntervalSec: t.AlertRepeatIntervalSec,
		AlertNoiseMode:         NormalizeAlertNoiseMode(t.AlertNoiseMode),
		AlertNoiseGraceSec:     NormalizeAlertNoiseGraceSec(t.AlertNoiseGraceSec),
		AlertNoiseSilent:       t.AlertNoiseSilent,
	})
}

type SMTPConfig struct {
	Enabled                bool         `yaml:"enabled" json:"enabled"`
	Host                   string       `yaml:"host" json:"host"`
	Port                   int          `yaml:"port" json:"port"`
	Encryption             string       `yaml:"encryption" json:"encryption"`
	Username               string       `yaml:"username,omitempty" json:"username"`
	Password               string       `yaml:"password,omitempty" json:"password"`
	HasPassword            bool         `yaml:"-" json:"has_password"`
	ClearPassword          bool         `yaml:"-" json:"clear_password"`
	From                   string       `yaml:"from" json:"from"`
	To                     string       `yaml:"to" json:"to"`
	Proxy                  SOCKS5Config `yaml:"proxy,omitempty" json:"proxy"`
	IncomingSMS            bool         `yaml:"incoming_sms" json:"incoming_sms"`
	IncomingCall           bool         `yaml:"incoming_call" json:"incoming_call"`
	DisconnectAlert        bool         `yaml:"disconnect_alert" json:"disconnect_alert"`
	AlertRepeatIntervalSec int          `yaml:"alert_repeat_interval_sec" json:"alert_repeat_interval_sec"`
	AlertNoiseMode         string       `yaml:"alert_noise_mode" json:"alert_noise_mode"`
	AlertNoiseGraceSec     int          `yaml:"alert_noise_grace_sec" json:"alert_noise_grace_sec"`
}

// MarshalJSON keeps the SMTP password and proxy password write-only in API responses.
func (s SMTPConfig) MarshalJSON() ([]byte, error) {
	proxy := s.Proxy
	proxy.HasPassword = proxy.HasPassword || proxy.Password != ""
	port := s.Port
	if port < 1 || port > 65535 {
		port = DefaultSMTPPort
	}
	return json.Marshal(struct {
		Enabled                bool         `json:"enabled"`
		Host                   string       `json:"host"`
		Port                   int          `json:"port"`
		Encryption             string       `json:"encryption"`
		Username               string       `json:"username"`
		HasPassword            bool         `json:"has_password"`
		From                   string       `json:"from"`
		To                     string       `json:"to"`
		Proxy                  SOCKS5Config `json:"proxy"`
		IncomingSMS            bool         `json:"incoming_sms"`
		IncomingCall           bool         `json:"incoming_call"`
		DisconnectAlert        bool         `json:"disconnect_alert"`
		AlertRepeatIntervalSec int          `json:"alert_repeat_interval_sec"`
		AlertNoiseMode         string       `json:"alert_noise_mode"`
		AlertNoiseGraceSec     int          `json:"alert_noise_grace_sec"`
	}{
		Enabled:                s.Enabled,
		Host:                   s.Host,
		Port:                   port,
		Encryption:             NormalizeSMTPEncryption(s.Encryption),
		Username:               s.Username,
		HasPassword:            s.HasPassword || s.Password != "",
		From:                   s.From,
		To:                     s.To,
		Proxy:                  proxy,
		IncomingSMS:            s.IncomingSMS,
		IncomingCall:           s.IncomingCall,
		DisconnectAlert:        s.DisconnectAlert,
		AlertRepeatIntervalSec: s.AlertRepeatIntervalSec,
		AlertNoiseMode:         NormalizeAlertNoiseMode(s.AlertNoiseMode),
		AlertNoiseGraceSec:     NormalizeAlertNoiseGraceSec(s.AlertNoiseGraceSec),
	})
}

type LoggingConfig struct {
	Level          string `yaml:"level" json:"level"`
	RingBufferSize int    `yaml:"ring_buffer_size" json:"ring_buffer_size"`
	APDUTrace      bool   `yaml:"apdu_trace" json:"apdu_trace"`
	IKETrace       bool   `yaml:"ike_trace" json:"ike_trace"`
}

type LineNotificationsConfig struct {
	Telegram LineTelegramConfig `yaml:"telegram,omitempty" json:"telegram"`
	SMTP     LineSMTPConfig     `yaml:"smtp,omitempty" json:"smtp"`
}

type LineSMTPConfig struct {
	PushMode  string `yaml:"push_mode,omitempty" json:"push_mode"`
	AlertMode string `yaml:"alert_mode,omitempty" json:"alert_mode"`
	To        string `yaml:"to,omitempty" json:"to"`
}

// MarshalJSON normalizes per-line SMTP target modes in API responses.
func (s LineSMTPConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		PushMode  string `json:"push_mode"`
		AlertMode string `json:"alert_mode"`
		To        string `json:"to"`
	}{
		PushMode:  NormalizeNotifyTargetMode(s.PushMode),
		AlertMode: NormalizeNotifyTargetMode(s.AlertMode),
		To:        strings.TrimSpace(s.To),
	})
}

type LineTelegramConfig struct {
	PushMode   string `yaml:"push_mode,omitempty" json:"push_mode"`
	AlertMode  string `yaml:"alert_mode,omitempty" json:"alert_mode"`
	BotToken   string `yaml:"bot_token,omitempty" json:"bot_token"`
	HasToken   bool   `yaml:"-" json:"has_token"`
	ClearToken bool   `yaml:"-" json:"clear_token"`
	ChatID     string `yaml:"chat_id,omitempty" json:"chat_id"`
}

// MarshalJSON keeps the per-line Telegram bot token write-only in API responses.
func (t LineTelegramConfig) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		PushMode  string `json:"push_mode"`
		AlertMode string `json:"alert_mode"`
		HasToken  bool   `json:"has_token"`
		ChatID    string `json:"chat_id"`
	}{
		PushMode:  NormalizeNotifyTargetMode(t.PushMode),
		AlertMode: NormalizeNotifyTargetMode(t.AlertMode),
		HasToken:  t.HasToken || strings.TrimSpace(t.BotToken) != "",
		ChatID:    t.ChatID,
	})
}

// LineConfig represents a provisioned SIM card / VoWiFi line.
// Keyed primarily by ID and bound strongly to ICCID + physical USB port path.
type LineConfig struct {
	ID            string                  `yaml:"id" json:"id"`
	Name          string                  `yaml:"name" json:"name"`
	Enabled       bool                    `yaml:"enabled" json:"enabled"`
	ICCID         string                  `yaml:"iccid" json:"iccid"`                     // Primary card identity (readable before PIN)
	IMSI          string                  `yaml:"imsi" json:"imsi"`                       // 15-digit IMSI
	MCC           string                  `yaml:"mcc" json:"mcc"`                         // 3-digit MCC
	MNC           string                  `yaml:"mnc" json:"mnc"`                         // 2 or 3-digit MNC
	USBPortPath   string                  `yaml:"usb_port_path" json:"usb_port_path"`     // Physical topology e.g. "1-2.1"
	ReaderName    string                  `yaml:"reader_name" json:"reader_name"`         // Informational / PCSC fallback
	PIN           string                  `yaml:"pin,omitempty" json:"-"`                 // Never serialized directly to public JSON
	HasPIN        bool                    `yaml:"-" json:"has_pin"`                       // Populated for UI
	IMEI          string                  `yaml:"imei" json:"imei"`                       // 15-digit IMEI
	IMEISV        string                  `yaml:"imeisv" json:"imeisv"`                   // 16-digit IMEISV for DEVICE_IDENTITY
	UserAgent     string                  `yaml:"user_agent,omitempty" json:"user_agent"` // Optional per-line IMS SIP User-Agent; empty uses global sip.default_user_agent
	MSISDN        string                  `yaml:"msisdn" json:"msisdn"`                   // Learned from P-Associated-URI or user-set
	SMSC          string                  `yaml:"smsc" json:"smsc"`                       // Read from EF_SMSP or user-set
	EPDGOverride  string                  `yaml:"epdg_override" json:"epdg_override"`     // Optional custom ePDG FQDN/IP
	ProxyMode     string                  `yaml:"proxy_mode,omitempty" json:"proxy_mode"` // "inherit" (default) | "direct" | "custom"
	SOCKS5        SOCKS5Config            `yaml:"socks5,omitempty" json:"socks5"`
	Notifications LineNotificationsConfig `yaml:"notifications,omitempty" json:"notifications"`
	APN           string                  `yaml:"apn" json:"apn"`                       // Default "ims"
	IDrMode       string                  `yaml:"idr_mode" json:"idr_mode"`             // "apn" (default) | "fqdn"
	CPMode        string                  `yaml:"cp_mode" json:"cp_mode"`               // "auto" (default) | "v6" | "v4" | "dual"
	UseReauthID   bool                    `yaml:"use_reauth_id" json:"use_reauth_id"`   // RFC 4187 fast reauth
	PANIConfig    PANIConfig              `yaml:"pani" json:"pani"`                     // P-Access-Network-Info settings
	DedicatedPort int                     `yaml:"dedicated_port" json:"dedicated_port"` // Optional per-line SIP UDP port (e.g. 5060, 5070)
	SIPAccounts   []SIPAccount            `yaml:"sip_accounts" json:"sip_accounts"`     // External SIP client credentials
	WebRTC        WebRTCLineSetup         `yaml:"webrtc" json:"webrtc"`                 // Built-in browser softphone credentials
	SoftUSIM      *SoftUSIMKeys           `yaml:"soft_usim,omitempty" json:"-"`         // Optional software Milenage keys for testing/virtual SIM
}

type PANIConfig struct {
	RawOverride   string `yaml:"raw_override" json:"raw_override"`
	AccessType    string `yaml:"access_type" json:"access_type"` // Default "IEEE-802.11"
	CountryEnable bool   `yaml:"country_enable" json:"country_enable"`
	CountryCode   string `yaml:"country_code" json:"country_code"` // Empty = derive from MCC
	NodeIDEnable  bool   `yaml:"node_id_enable" json:"node_id_enable"`
	NodeID        string `yaml:"node_id" json:"node_id"` // 12 hex digits MAC
}

type SIPAccount struct {
	Username    string `yaml:"username" json:"username"`
	Password    string `yaml:"password" json:"password"`
	HasPassword bool   `yaml:"-" json:"has_password"`
}

type WebRTCLineSetup struct {
	Enabled     bool   `yaml:"enabled" json:"enabled"`
	Username    string `yaml:"username" json:"username"`
	Password    string `yaml:"password" json:"password"`
	HasPassword bool   `yaml:"-" json:"has_password"`
}

// MarshalJSON exposes the SIP account password to the authenticated WebUI while
// keeping has_password populated accurately.
func (a SIPAccount) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Username    string `json:"username"`
		Password    string `json:"password"`
		HasPassword bool   `json:"has_password"`
	}{
		Username:    a.Username,
		Password:    a.Password,
		HasPassword: a.HasPassword || a.Password != "",
	})
}

// MarshalJSON keeps the WebRTC softphone password write-only.
func (w WebRTCLineSetup) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Enabled     bool   `json:"enabled"`
		Username    string `json:"username"`
		HasPassword bool   `json:"has_password"`
	}{
		Enabled:     w.Enabled,
		Username:    w.Username,
		HasPassword: w.HasPassword || w.Password != "",
	})
}

// SoftUSIMKeys allows pure software Milenage authentication in unit/integration tests or virtual SIMs.
type SoftUSIMKeys struct {
	Ki  string `yaml:"ki"`
	OPc string `yaml:"opc"`
	OP  string `yaml:"op,omitempty"`
	SQN string `yaml:"sqn,omitempty"`
}

// Default returns a populated default Config.
func Default() Config {
	return Config{
		Language: DefaultLanguage,
		Server: ServerConfig{
			Listen:  "0.0.0.0:8443",
			DataDir: "./data",
			TLS: TLSConfig{
				Enabled:        true,
				AutoSelfSigned: true,
			},
			Auth: AuthConfig{
				Username:   "admin",
				SessionTTL: 12 * time.Hour,
			},
		},
		HAL: HALConfig{
			Driver:              "auto",
			HotplugPollInterval: 1500 * time.Millisecond,
			APDUTimeout:         5 * time.Second,
			MinPINRetries:       2,
			ESIM: ESIMConfig{
				DownloadTimeout:          300 * time.Second,
				AutoProcessNotifications: true,
			},
		},
		EPDG: EPDGConfig{
			IKERekeyInterval:     180 * time.Minute,
			ESPRekeyInterval:     30 * time.Minute,
			NATKeepaliveInterval: 20 * time.Second,
			DPDInterval:          25 * time.Second,
			DPDMaxRetries:        4,
			TunMTU:               1400,
			SOCKS5: SOCKS5Config{
				IPFamily: "prefer_ipv4",
			},
			Retry: RetryConfig{
				MaxAttempts:        3,
				BaseInterval:       15 * time.Second,
				MaxInterval:        120 * time.Second,
				AutoRecoverNetwork: true,
			},
		},
		SIP: SIPGlobalConfig{
			RoutingMode:      "both",
			ListenUDP:        "0.0.0.0:5060",
			ListenTCP:        "0.0.0.0:5060",
			ListenTLS:        "0.0.0.0:5061",
			RTPPortStart:     10000,
			RTPPortEnd:       20000,
			RingTimeout:      35 * time.Second,
			DefaultUserAgent: DefaultSIPUserAgent,
		},
		Notifications: NotificationsConfig{
			Webhook: WebhookConfig{IncomingSMS: true, IncomingCall: true},
			RSS:     RSSConfig{SMS: true, Calls: true, Status: true},
			Telegram: TelegramConfig{
				APIURL:                 DefaultTelegramAPIURL,
				Proxy:                  SOCKS5Config{IPFamily: "prefer_ipv4"},
				IncomingSMS:            true,
				IncomingCall:           true,
				DisconnectAlert:        true,
				AlertRepeatIntervalSec: DefaultTelegramAlertRepeatSec,
				AlertNoiseMode:         AlertNoiseModeOff,
				AlertNoiseGraceSec:     DefaultAlertNoiseGraceSec,
				AlertNoiseSilent:       false,
			},
			SMTP: SMTPConfig{
				Port:                   DefaultSMTPPort,
				Encryption:             SMTPEncryptionStartTLS,
				Proxy:                  SOCKS5Config{IPFamily: "prefer_ipv4"},
				IncomingSMS:            true,
				IncomingCall:           true,
				DisconnectAlert:        true,
				AlertRepeatIntervalSec: DefaultTelegramAlertRepeatSec,
				AlertNoiseMode:         AlertNoiseModeOff,
				AlertNoiseGraceSec:     DefaultAlertNoiseGraceSec,
			},
		},
		Logging: LoggingConfig{
			Level:          "info",
			RingBufferSize: 2000,
		},
	}
}

// Manager provides thread-safe config loading, persistence, and environment overrides.
type Manager struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

// LoadOrInit loads configuration from path (creating a default file if absent) and applies env overrides.
func LoadOrInit(path string) (*Manager, error) {
	cfg := Default()
	fileMissing := false
	if path != "" {
		if data, err := os.ReadFile(path); err == nil {
			if err := yaml.Unmarshal(data, &cfg); err != nil {
				return nil, fmt.Errorf("parse config %s: %w", path, err)
			}
		} else if errors.Is(err, os.ErrNotExist) {
			fileMissing = true
		} else {
			return nil, fmt.Errorf("read config %s: %w", path, err)
		}
	}

	generatedAny := false
	for i := range cfg.Lines {
		if DigitsOnly(cfg.Lines[i].IMEI) == "" {
			prof := GenerateRandomDeviceProfile()
			cfg.Lines[i].IMEI = prof.IMEI
			if strings.TrimSpace(cfg.Lines[i].UserAgent) == "" {
				cfg.Lines[i].UserAgent = prof.UserAgent
			}
			generatedAny = true
		}
	}

	applyEnvOverrides(&cfg)
	normalizeConfig(&cfg)

	m := &Manager{
		path: path,
		cfg:  cfg,
	}
	if path != "" && (fileMissing || generatedAny) {
		if err := m.Save(); err != nil {
			return nil, err
		}
	}
	return m, nil
}

func applyEnvOverrides(c *Config) {
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_LANGUAGE")); v != "" {
		c.Language = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_LISTEN")); v != "" {
		c.Server.Listen = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_DATA_DIR")); v != "" {
		c.Server.DataDir = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_ADVERTISE_ADDR")); v != "" {
		c.Server.AdvertiseAddress = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_HAL_DRIVER")); v != "" {
		c.HAL.Driver = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_LOG_LEVEL")); v != "" {
		c.Logging.Level = strings.ToLower(v)
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_APDU_TRACE")); v != "" {
		c.Logging.APDUTrace = v == "1" || strings.EqualFold(v, "true")
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_IKE_TRACE")); v != "" {
		c.Logging.IKETrace = v == "1" || strings.EqualFold(v, "true")
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_TLS_ENABLED")); v != "" {
		c.Server.TLS.Enabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_ADMIN_USERNAME")); v != "" {
		c.Server.Auth.Username = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_SESSION_TTL")); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			c.Server.Auth.SessionTTL = d
		}
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_DEFAULT_USER_AGENT")); v != "" {
		c.SIP.DefaultUserAgent = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_SOCKS5_ENABLED")); v != "" {
		c.EPDG.SOCKS5.Enabled = v == "1" || strings.EqualFold(v, "true")
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_SOCKS5_ADDR")); v != "" {
		c.EPDG.SOCKS5.Address = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_SOCKS5_USER")); v != "" {
		c.EPDG.SOCKS5.Username = v
	}
	if v, ok := os.LookupEnv("VOWIFIGW_SOCKS5_PASS"); ok {
		c.EPDG.SOCKS5.Password = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_SOCKS5_REMOTE_DNS")); v != "" {
		c.EPDG.SOCKS5.RemoteDNS = v
	}
	if v := strings.TrimSpace(os.Getenv("VOWIFIGW_SOCKS5_IP_FAMILY")); v != "" {
		c.EPDG.SOCKS5.IPFamily = v
	}
}

func normalizeConfig(c *Config) {
	c.Language = NormalizeLanguage(c.Language)
	if c.Server.DataDir == "" {
		c.Server.DataDir = "./data"
	}
	if c.Server.Listen == "" {
		c.Server.Listen = "0.0.0.0:8443"
	}
	if strings.TrimSpace(c.Server.Auth.Username) == "" {
		c.Server.Auth.Username = "admin"
	}
	if c.Server.Auth.SessionTTL <= 0 {
		c.Server.Auth.SessionTTL = 12 * time.Hour
	}
	switch c.HAL.Driver {
	case "ccid", "pcsc", "auto":
	default:
		c.HAL.Driver = "auto"
	}
	if c.HAL.MinPINRetries < 1 {
		c.HAL.MinPINRetries = 2
	}
	if c.HAL.APDUTimeout <= 0 {
		c.HAL.APDUTimeout = 5 * time.Second
	}
	if c.EPDG.TunMTU < 1280 {
		c.EPDG.TunMTU = 1400
	}
	NormalizeSOCKS5(&c.EPDG.SOCKS5)
	c.Notifications.SMSAPI.Token = strings.TrimSpace(c.Notifications.SMSAPI.Token)
	c.Notifications.RSS.Token = strings.TrimSpace(c.Notifications.RSS.Token)
	normalizeTelegramConfig(&c.Notifications.Telegram)
	normalizeSMTPConfig(&c.Notifications.SMTP)
	c.SIP.DefaultUserAgent = strings.TrimSpace(c.SIP.DefaultUserAgent)
	if c.SIP.DefaultUserAgent == "" {
		c.SIP.DefaultUserAgent = DefaultSIPUserAgent
	}
	for i := range c.Lines {
		NormalizeLine(&c.Lines[i])
	}
}

// NormalizeSOCKS5 canonicalizes a SOCKS5 endpoint (accepting optional socks5:// or socks5h:// URLs),
// IP family policy, remote DNS port, and HasPassword flag.
func NormalizeSOCKS5(s *SOCKS5Config) {
	s.Address = strings.TrimSpace(s.Address)
	s.Username = strings.TrimSpace(s.Username)
	s.RemoteDNS = strings.TrimSpace(s.RemoteDNS)
	s.IPFamily = strings.ToLower(strings.TrimSpace(s.IPFamily))

	lowerAddr := strings.ToLower(s.Address)
	if strings.HasPrefix(lowerAddr, "socks5://") || strings.HasPrefix(lowerAddr, "socks5h://") {
		if u, err := url.Parse(s.Address); err == nil && u.Host != "" {
			s.Address = u.Host
			if u.User != nil {
				if s.Username == "" {
					s.Username = u.User.Username()
				}
				if pw, ok := u.User.Password(); ok && s.Password == "" && !s.ClearPassword {
					s.Password = pw
				}
			}
		}
	}

	switch s.IPFamily {
	case "prefer_ipv4", "prefer_ipv6", "ipv4_only", "ipv6_only":
	default:
		s.IPFamily = "prefer_ipv4"
	}

	if s.RemoteDNS != "" {
		if _, _, err := net.SplitHostPort(s.RemoteDNS); err != nil {
			s.RemoteDNS = net.JoinHostPort(strings.Trim(s.RemoteDNS, "[]"), "53")
		}
	}
	s.HasPassword = s.Password != ""
}

// ValidateRSSToken accepts an empty token (checked against Enabled at save time)
// or a non-whitespace, printable token up to 256 bytes.
func ValidateRSSToken(token string) error {
	if token == "" {
		return nil
	}
	if len(token) > 256 {
		return fmt.Errorf("rss token exceeds maximum length of 256 bytes")
	}
	for _, r := range token {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("rss token cannot contain whitespace or control characters")
		}
	}
	return nil
}

// ValidateTelegramAPIURL accepts an empty URL (meaning the public Bot API) or
// an absolute HTTP(S) base URL without credentials, query, or fragment.
func ValidateTelegramAPIURL(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("telegram api_url is invalid: %w", err)
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme != "http" && scheme != "https") || u.Host == "" || u.Opaque != "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("telegram api_url must be an absolute http(s) URL without userinfo, query, or fragment")
	}
	return nil
}

func normalizeTelegramConfig(t *TelegramConfig) {
	t.APIURL = strings.TrimSpace(t.APIURL)
	if t.APIURL == "" {
		t.APIURL = DefaultTelegramAPIURL
	}
	if ValidateTelegramAPIURL(t.APIURL) == nil {
		t.APIURL = strings.TrimRight(t.APIURL, "/")
	}
	if t.AlertRepeatIntervalSec < 0 {
		t.AlertRepeatIntervalSec = DefaultTelegramAlertRepeatSec
	}
	t.AlertNoiseMode = NormalizeAlertNoiseMode(t.AlertNoiseMode)
	t.AlertNoiseGraceSec = NormalizeAlertNoiseGraceSec(t.AlertNoiseGraceSec)
	NormalizeSOCKS5(&t.Proxy)
}

// NormalizeSMTPEncryption canonicalizes an SMTP transport encryption setting.
// Empty or unknown values default to SMTPEncryptionStartTLS.
func NormalizeSMTPEncryption(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case SMTPEncryptionTLS, "ssl", "smtps", "implicit_tls":
		return SMTPEncryptionTLS
	case SMTPEncryptionNone, "plain":
		return SMTPEncryptionNone
	case SMTPEncryptionStartTLS, "":
		return SMTPEncryptionStartTLS
	default:
		return SMTPEncryptionStartTLS
	}
}

// IsSupportedSMTPEncryption reports whether raw names a supported SMTP encryption mode.
func IsSupportedSMTPEncryption(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", SMTPEncryptionStartTLS, SMTPEncryptionTLS, "ssl", "smtps", "implicit_tls", SMTPEncryptionNone, "plain":
		return true
	default:
		return false
	}
}

// ValidateSMTPHost accepts an empty host (checked against Enabled at save time)
// or a valid hostname / IPv4 / IPv6 literal without port, scheme, userinfo, or whitespace.
func ValidateSMTPHost(host string) error {
	host = strings.TrimSpace(host)
	if host == "" {
		return nil
	}
	for _, r := range host {
		if r <= 0x20 || r == 0x7f || r == '/' || r == '@' {
			return fmt.Errorf("smtp host cannot contain whitespace, control characters, '/', or '@'")
		}
	}
	hasLeft := strings.HasPrefix(host, "[")
	hasRight := strings.HasSuffix(host, "]")
	if hasLeft != hasRight {
		return fmt.Errorf("smtp host has unmatched brackets")
	}
	unbracketed := strings.Trim(host, "[]")
	if unbracketed == "" {
		return fmt.Errorf("smtp host cannot be empty")
	}
	if net.ParseIP(unbracketed) != nil {
		return nil
	}
	if strings.ContainsAny(host, ":[]") {
		return fmt.Errorf("smtp host must not include a port or invalid IPv6 literal")
	}
	return nil
}

func validateEmailAddr(addr string) error {
	if addr == "" {
		return fmt.Errorf("email address cannot be empty")
	}
	for _, r := range addr {
		if r <= 0x20 || r == 0x7f {
			return fmt.Errorf("email address cannot contain whitespace or control characters")
		}
	}
	parts := strings.Split(addr, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return fmt.Errorf("invalid email address %q", addr)
	}
	return nil
}

// ParseSMTPFrom parses the sender address (display name allowed), falling back
// to fallbackUsername when from is empty.
func ParseSMTPFrom(from, fallbackUsername string) (*mail.Address, error) {
	raw := strings.TrimSpace(from)
	if raw == "" {
		raw = strings.TrimSpace(fallbackUsername)
	}
	if raw == "" {
		return nil, fmt.Errorf("smtp sender address is empty")
	}
	if strings.ContainsAny(raw, "\r\n") {
		return nil, fmt.Errorf("smtp sender address cannot contain newlines")
	}
	addr, err := mail.ParseAddress(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid smtp sender address: %w", err)
	}
	if err := validateEmailAddr(addr.Address); err != nil {
		return nil, fmt.Errorf("invalid smtp sender address: %w", err)
	}
	return addr, nil
}

// ValidateSMTPFromField accepts an empty From value (allowed when falling back
// to Username or while SMTP is disabled) or a valid single email address.
func ValidateSMTPFromField(raw string) error {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	_, err := ParseSMTPFrom(raw, "")
	return err
}

func replaceSemicolonsOutsideQuotes(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inQuotes := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			b.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' && inQuotes {
			b.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '"' {
			inQuotes = !inQuotes
			b.WriteByte(ch)
			continue
		}
		if ch == ';' && !inQuotes {
			b.WriteByte(',')
			continue
		}
		b.WriteByte(ch)
	}
	return b.String()
}

// ParseSMTPRecipients parses a comma- or semicolon-separated list of email
// addresses, validates each entry, and deduplicates case-insensitively on address.
func ParseSMTPRecipients(raw string) ([]mail.Address, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if strings.ContainsAny(raw, "\r\n") {
		return nil, fmt.Errorf("smtp recipient list cannot contain newlines")
	}
	parsed, err := mail.ParseAddressList(raw)
	if err != nil && strings.Contains(raw, ";") {
		parsed, err = mail.ParseAddressList(replaceSemicolonsOutsideQuotes(raw))
	}
	if err != nil {
		return nil, fmt.Errorf("invalid smtp recipient list: %w", err)
	}
	seen := make(map[string]struct{}, len(parsed))
	out := make([]mail.Address, 0, len(parsed))
	for _, p := range parsed {
		if p == nil {
			continue
		}
		if err := validateEmailAddr(p.Address); err != nil {
			return nil, err
		}
		key := strings.ToLower(p.Address)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, *p)
	}
	return out, nil
}

func normalizeSMTPConfig(s *SMTPConfig) {
	s.Host = strings.TrimSpace(s.Host)
	if s.Port < 1 || s.Port > 65535 {
		s.Port = DefaultSMTPPort
	}
	s.Encryption = NormalizeSMTPEncryption(s.Encryption)
	s.Username = strings.TrimSpace(s.Username)
	s.From = strings.TrimSpace(s.From)
	s.To = strings.TrimSpace(s.To)
	if s.AlertRepeatIntervalSec < 0 {
		s.AlertRepeatIntervalSec = DefaultTelegramAlertRepeatSec
	}
	s.AlertNoiseMode = NormalizeAlertNoiseMode(s.AlertNoiseMode)
	s.AlertNoiseGraceSec = NormalizeAlertNoiseGraceSec(s.AlertNoiseGraceSec)
	NormalizeSOCKS5(&s.Proxy)
	s.HasPassword = s.Password != ""
}

// ResolveLineSMTPTargets resolves the effective SMTP delivery targets for a line
// under the specified target mode ("global" | "custom" | "both" | "off").
// In "both" mode, global and per-line custom recipients are emitted as separate
// SMTPConfig entries (avoiding To-header leakage between targets), while any
// recipient already covered by the global target is deduplicated case-insensitively.
func ResolveLineSMTPTargets(global SMTPConfig, line LineSMTPConfig, mode string) []SMTPConfig {
	if !global.Enabled {
		return nil
	}
	normMode := NormalizeNotifyTargetMode(mode)
	if normMode == NotifyTargetOff {
		return nil
	}
	host := strings.TrimSpace(global.Host)
	if host == "" || ValidateSMTPHost(host) != nil {
		return nil
	}
	if _, err := ParseSMTPFrom(global.From, global.Username); err != nil {
		return nil
	}

	port := global.Port
	if port < 1 || port > 65535 {
		port = DefaultSMTPPort
	}
	enc := NormalizeSMTPEncryption(global.Encryption)

	makeTarget := func(addrs []mail.Address) SMTPConfig {
		parts := make([]string, len(addrs))
		for i, a := range addrs {
			parts[i] = a.String()
		}
		t := global
		t.Host = host
		t.Port = port
		t.Encryption = enc
		t.To = strings.Join(parts, ", ")
		t.HasPassword = global.Password != ""
		t.ClearPassword = false
		return t
	}

	seen := make(map[string]struct{})
	var targets []SMTPConfig
	if normMode == NotifyTargetGlobal || normMode == NotifyTargetBoth {
		if gAddrs, err := ParseSMTPRecipients(global.To); err == nil && len(gAddrs) > 0 {
			for _, a := range gAddrs {
				seen[strings.ToLower(a.Address)] = struct{}{}
			}
			targets = append(targets, makeTarget(gAddrs))
		}
	}
	if normMode == NotifyTargetCustom || normMode == NotifyTargetBoth {
		if lAddrs, err := ParseSMTPRecipients(line.To); err == nil && len(lAddrs) > 0 {
			filtered := make([]mail.Address, 0, len(lAddrs))
			for _, a := range lAddrs {
				key := strings.ToLower(a.Address)
				if _, dup := seen[key]; dup {
					continue
				}
				seen[key] = struct{}{}
				filtered = append(filtered, a)
			}
			if len(filtered) > 0 {
				targets = append(targets, makeTarget(filtered))
			}
		}
	}
	return targets
}

// ResolveLineTelegramTargets resolves the effective Telegram delivery targets
// for a line under the specified target mode ("global" | "custom" | "both" | "off").
// Resolved targets inherit the global APIURL and Proxy settings. When both line
// BotToken and ChatID are empty, the dedicated target is ignored; when only one
// is empty, that field falls back to the global value. In "both" mode, identical
// resolved (BotToken, ChatID) pairs are deduplicated to a single target.
func ResolveLineTelegramTargets(global TelegramConfig, line LineTelegramConfig, mode string) []TelegramConfig {
	if !global.Enabled {
		return nil
	}
	normMode := NormalizeNotifyTargetMode(mode)
	if normMode == NotifyTargetOff {
		return nil
	}

	gTok := strings.TrimSpace(global.BotToken)
	gChat := strings.TrimSpace(global.ChatID)
	lTok := strings.TrimSpace(line.BotToken)
	lChat := strings.TrimSpace(line.ChatID)

	makeTarget := func(tok, chat string) TelegramConfig {
		t := global
		t.BotToken = tok
		t.ChatID = chat
		t.HasToken = tok != ""
		t.ClearToken = false
		return t
	}

	var targets []TelegramConfig
	if (normMode == NotifyTargetGlobal || normMode == NotifyTargetBoth) && gTok != "" && gChat != "" {
		targets = append(targets, makeTarget(gTok, gChat))
	}
	if (normMode == NotifyTargetCustom || normMode == NotifyTargetBoth) && (lTok != "" || lChat != "") {
		tok := lTok
		if tok == "" {
			tok = gTok
		}
		chat := lChat
		if chat == "" {
			chat = gChat
		}
		if tok != "" && chat != "" {
			if len(targets) == 0 || targets[0].BotToken != tok || targets[0].ChatID != chat {
				targets = append(targets, makeTarget(tok, chat))
			}
		}
	}
	return targets
}

// ResolveLineSOCKS5 resolves the effective SOCKS5 configuration for a SIM line.
// It returns (nil, nil) when the line should connect directly, and returns an
// explicit error (fail-closed) when proxy mode requires SOCKS5 but the address is invalid.
func ResolveLineSOCKS5(global EPDGConfig, line LineConfig) (*SOCKS5Config, error) {
	mode := strings.ToLower(strings.TrimSpace(line.ProxyMode))
	switch mode {
	case "direct":
		return nil, nil
	case "custom":
		cfg := line.SOCKS5
		cfg.Enabled = true
		NormalizeSOCKS5(&cfg)
		if host, port, err := net.SplitHostPort(cfg.Address); cfg.Address == "" || err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("单卡 SOCKS5 代理地址未配置或格式无效 (%q)", cfg.Address)
		}
		return &cfg, nil
	default: // "inherit" or empty
		if !global.SOCKS5.Enabled {
			return nil, nil
		}
		cfg := global.SOCKS5
		NormalizeSOCKS5(&cfg)
		if host, port, err := net.SplitHostPort(cfg.Address); cfg.Address == "" || err != nil || host == "" || port == "" {
			return nil, fmt.Errorf("全局 SOCKS5 代理已启用但地址未配置或格式无效 (%q)", cfg.Address)
		}
		return &cfg, nil
	}
}

// NormalizeLine fills derived 3GPP defaults (IMEISV, APN, IDr, CPMode, WebRTC credentials).
func NormalizeLine(l *LineConfig) {
	l.ICCID = strings.TrimSpace(l.ICCID)
	l.IMSI = strings.TrimSpace(l.IMSI)
	if l.APN == "" {
		l.APN = "ims"
	}
	l.IDrMode = strings.ToLower(strings.TrimSpace(l.IDrMode))
	if l.IDrMode != "apn" && l.IDrMode != "fqdn" {
		l.IDrMode = "apn"
	}
	l.CPMode = strings.ToLower(strings.TrimSpace(l.CPMode))
	switch l.CPMode {
	case "auto", "v6", "v4", "dual":
	default:
		l.CPMode = "auto"
	}
	l.ProxyMode = strings.ToLower(strings.TrimSpace(l.ProxyMode))
	switch l.ProxyMode {
	case "inherit", "direct", "custom":
	default:
		l.ProxyMode = "inherit"
	}
	if l.ProxyMode == "custom" {
		l.SOCKS5.Enabled = true
	}
	NormalizeSOCKS5(&l.SOCKS5)
	l.Notifications.Telegram.PushMode = NormalizeNotifyTargetMode(l.Notifications.Telegram.PushMode)
	l.Notifications.Telegram.AlertMode = NormalizeNotifyTargetMode(l.Notifications.Telegram.AlertMode)
	l.Notifications.Telegram.BotToken = strings.TrimSpace(l.Notifications.Telegram.BotToken)
	l.Notifications.Telegram.ChatID = strings.TrimSpace(l.Notifications.Telegram.ChatID)
	l.Notifications.Telegram.HasToken = l.Notifications.Telegram.BotToken != ""
	l.Notifications.SMTP.PushMode = NormalizeNotifyTargetMode(l.Notifications.SMTP.PushMode)
	l.Notifications.SMTP.AlertMode = NormalizeNotifyTargetMode(l.Notifications.SMTP.AlertMode)
	l.Notifications.SMTP.To = strings.TrimSpace(l.Notifications.SMTP.To)
	l.UserAgent = strings.TrimSpace(l.UserAgent)
	l.IMEI = DigitsOnly(l.IMEI)
	rawSV := DigitsOnly(l.IMEISV)
	if len(l.IMEI) >= 14 {
		if len(rawSV) == 16 && strings.HasPrefix(rawSV, l.IMEI[:14]) {
			l.IMEISV = rawSV
		} else {
			svn := "01"
			if len(rawSV) == 16 {
				svn = rawSV[14:16]
			}
			l.IMEISV = DeriveIMEISV(l.IMEI, svn)
		}
	} else {
		l.IMEISV = rawSV
	}
	if l.PANIConfig.AccessType == "" {
		l.PANIConfig.AccessType = "IEEE-802.11"
	}
	if l.WebRTC.Username == "" {
		if l.ID != "" {
			l.WebRTC.Username = "webrtc-" + l.ID
		} else {
			l.WebRTC.Username = "webrtc"
		}
	}
	if l.WebRTC.Password == "" {
		l.WebRTC.Password = randomToken(12)
	}
	l.WebRTC.HasPassword = l.WebRTC.Password != ""
	for i := range l.SIPAccounts {
		l.SIPAccounts[i].Username = strings.TrimSpace(l.SIPAccounts[i].Username)
		l.SIPAccounts[i].HasPassword = l.SIPAccounts[i].Password != ""
	}
	l.HasPIN = l.PIN != ""
}

// ValidateLineIdentity enforces that a provisioned SIM line has both non-empty
// ICCID and IMSI values so empty or cardless configurations can never be created or saved.
func ValidateLineIdentity(line LineConfig) error {
	iccid := strings.TrimSpace(line.ICCID)
	imsi := strings.TrimSpace(line.IMSI)
	if iccid == "" && imsi == "" {
		return fmt.Errorf("%w: iccid and imsi cannot be empty", ErrInvalidLineIdentity)
	}
	if iccid == "" {
		return fmt.Errorf("%w: iccid cannot be empty", ErrInvalidLineIdentity)
	}
	if imsi == "" {
		return fmt.Errorf("%w: imsi cannot be empty", ErrInvalidLineIdentity)
	}
	return nil
}

// ValidateSIPAccounts enforces that every exposed local SIP account has both
// a username and a non-empty password, and that usernames are unique within a
// line. Empty passwords would otherwise let unauthenticated local SIP callers
// use that line.
func ValidateSIPAccounts(accounts []SIPAccount) error {
	seen := make(map[string]struct{}, len(accounts))
	for i, acct := range accounts {
		username := strings.TrimSpace(acct.Username)
		if username == "" {
			return fmt.Errorf("%w: account #%d has no username", ErrInvalidSIPAccount, i+1)
		}
		if strings.TrimSpace(acct.Password) == "" {
			return fmt.Errorf("%w: account %q has an empty password", ErrInvalidSIPAccount, username)
		}
		if _, exists := seen[username]; exists {
			return fmt.Errorf("%w: duplicate username %q", ErrInvalidSIPAccount, username)
		}
		seen[username] = struct{}{}
	}
	return nil
}

func DigitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// NormalizeLanguage canonicalizes a configured language tag to a supported
// console language ("en" or "zh-CN"). Unknown values fall back to English.
func NormalizeLanguage(value string) string {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "zh", "zh-cn", "zh_cn", "zh-hans":
		return "zh-CN"
	case "en", "en-us", "en-gb":
		return "en"
	default:
		return DefaultLanguage
	}
}

// IsSupportedLanguage reports whether value names a supported console language.
func IsSupportedLanguage(value string) bool {
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "zh", "zh-cn", "zh_cn", "zh-hans", "en", "en-us", "en-gb":
		return true
	default:
		return false
	}
}

// DeriveIMEISV derives a 16-digit 3GPP IMEISV from a 15-digit IMEI (first 14 digits TAC+SNR + 2-digit SVN).
func DeriveIMEISV(imei, svn string) string {
	d := DigitsOnly(imei)
	if len(d) == 0 {
		return ""
	}
	if len(d) >= 14 {
		d = d[:14]
	} else {
		d = d + strings.Repeat("0", 14-len(d))
	}
	s := DigitsOnly(svn)
	if len(s) == 0 {
		s = "01"
	} else if len(s) == 1 {
		s = "0" + s
	} else if len(s) > 2 {
		s = s[:2]
	}
	return d + s
}

// EPDGFQDN returns the line's configured ePDG override or standard 3GPP ePDG FQDN:
// epdg.epc.mnc<MNC3>.mcc<MCC3>.pub.3gppnetwork.org
func (l LineConfig) EPDGFQDN() string {
	if strings.TrimSpace(l.EPDGOverride) != "" {
		return strings.TrimSpace(l.EPDGOverride)
	}
	mcc := padLeftZero(l.MCC, 3)
	mnc := padLeftZero(l.MNC, 3)
	return fmt.Sprintf("epdg.epc.mnc%s.mcc%s.pub.3gppnetwork.org", mnc, mcc)
}

// IMSRealm returns ims.mnc<MNC3>.mcc<MCC3>.3gppnetwork.org
func (l LineConfig) IMSRealm() string {
	mcc := padLeftZero(l.MCC, 3)
	mnc := padLeftZero(l.MNC, 3)
	return fmt.Sprintf("ims.mnc%s.mcc%s.3gppnetwork.org", mnc, mcc)
}

// EAPNAI returns 0<IMSI>@nai.epc.mnc<MNC3>.mcc<MCC3>.3gppnetwork.org
func (l LineConfig) EAPNAI() string {
	mcc := padLeftZero(l.MCC, 3)
	mnc := padLeftZero(l.MNC, 3)
	return fmt.Sprintf("0%s@nai.epc.mnc%s.mcc%s.3gppnetwork.org", l.IMSI, mnc, mcc)
}

// IDrValue returns either bare APN ("ims") or full APN-FQDN per 3GPP TS 24.302 §7.2.2.1.
func (l LineConfig) IDrValue() string {
	apn := strings.ToLower(strings.TrimSpace(l.APN))
	if apn == "" {
		apn = "ims"
	}
	if l.IDrMode == "fqdn" {
		mcc := padLeftZero(l.MCC, 3)
		mnc := padLeftZero(l.MNC, 3)
		return fmt.Sprintf("%s.apn.epc.mnc%s.mcc%s.pub.3gppnetwork.org", apn, mnc, mcc)
	}
	return apn
}

func padLeftZero(s string, width int) string {
	s = DigitsOnly(s)
	if len(s) >= width {
		return s
	}
	return strings.Repeat("0", width-len(s)) + s
}

func randomToken(bytesLen int) string {
	b := make([]byte, bytesLen)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 36)
	}
	return hex.EncodeToString(b)
}

// Snapshot returns a deep-enough copy of Config safe for concurrent readers.
func (m *Manager) Snapshot() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.cfg
	cp.EPDG.SOCKS5.HasPassword = m.cfg.EPDG.SOCKS5.Password != ""
	cp.Notifications.Webhook.HasSecret = m.cfg.Notifications.Webhook.Secret != ""
	cp.Notifications.Telegram.HasToken = m.cfg.Notifications.Telegram.BotToken != ""
	cp.Notifications.Telegram.Proxy.HasPassword = m.cfg.Notifications.Telegram.Proxy.Password != ""
	cp.Notifications.SMTP.HasPassword = m.cfg.Notifications.SMTP.Password != ""
	cp.Notifications.SMTP.Proxy.HasPassword = m.cfg.Notifications.SMTP.Proxy.Password != ""
	cp.Lines = make([]LineConfig, len(m.cfg.Lines))
	for i, l := range m.cfg.Lines {
		l.HasPIN = l.PIN != ""
		l.SOCKS5.HasPassword = l.SOCKS5.Password != ""
		l.Notifications.Telegram.HasToken = l.Notifications.Telegram.BotToken != ""
		l.WebRTC.HasPassword = l.WebRTC.Password != ""
		if len(l.SIPAccounts) > 0 {
			accts := make([]SIPAccount, len(l.SIPAccounts))
			copy(accts, l.SIPAccounts)
			for j := range accts {
				accts[j].HasPassword = accts[j].Password != ""
			}
			l.SIPAccounts = accts
		}
		cp.Lines[i] = l
	}
	return cp
}

// UpsertLine updates an existing line by ID (preserving saved PIN if empty) or appends a new line, and saves to disk.
func (m *Manager) UpsertLine(line LineConfig) (LineConfig, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	line.ICCID = strings.TrimSpace(line.ICCID)
	line.IMSI = strings.TrimSpace(line.IMSI)
	if err := ValidateLineIdentity(line); err != nil {
		return LineConfig{}, err
	}
	line.Notifications.SMTP.To = strings.TrimSpace(line.Notifications.SMTP.To)
	if _, err := ParseSMTPRecipients(line.Notifications.SMTP.To); err != nil {
		return LineConfig{}, fmt.Errorf("%w: %v", ErrInvalidSMTPRecipient, err)
	}

	for i := range line.SIPAccounts {
		line.SIPAccounts[i].Username = strings.TrimSpace(line.SIPAccounts[i].Username)
	}

	if line.ID == "" {
		line.ID = strconv.Itoa(len(m.cfg.Lines) + 1)
		for m.findLineIdxLocked(line.ID) >= 0 {
			line.ID = randomToken(4)
		}
	}

	if DigitsOnly(line.IMEI) == "" {
		prof := GenerateRandomDeviceProfile()
		line.IMEI = prof.IMEI
		if strings.TrimSpace(line.UserAgent) == "" {
			line.UserAgent = prof.UserAgent
		}
	}

	idx := m.findLineIdxLocked(line.ID)
	if idx >= 0 {
		existing := m.cfg.Lines[idx]
		if line.PIN == "" {
			line.PIN = existing.PIN
		}
		if line.WebRTC.Password == "" {
			line.WebRTC.Password = existing.WebRTC.Password
		}
		existingSIPPasswords := make(map[string]string, len(existing.SIPAccounts))
		for _, acct := range existing.SIPAccounts {
			if acct.Password != "" {
				existingSIPPasswords[acct.Username] = acct.Password
			}
		}
		for i := range line.SIPAccounts {
			if line.SIPAccounts[i].Password == "" {
				if pw, ok := existingSIPPasswords[line.SIPAccounts[i].Username]; ok {
					line.SIPAccounts[i].Password = pw
				}
			}
		}
		if err := ValidateSIPAccounts(line.SIPAccounts); err != nil {
			return LineConfig{}, err
		}
		clearSOCKS5PW := line.SOCKS5.ClearPassword
		NormalizeSOCKS5(&line.SOCKS5)
		if clearSOCKS5PW || (strings.TrimSpace(line.SOCKS5.Username) == "" && line.SOCKS5.Password == "") {
			line.SOCKS5.Password = ""
		} else if line.SOCKS5.Password == "" {
			line.SOCKS5.Password = existing.SOCKS5.Password
		}
		line.SOCKS5.ClearPassword = false
		clearTGToken := line.Notifications.Telegram.ClearToken
		line.Notifications.Telegram.BotToken = strings.TrimSpace(line.Notifications.Telegram.BotToken)
		if clearTGToken {
			line.Notifications.Telegram.BotToken = ""
		} else if line.Notifications.Telegram.BotToken == "" {
			line.Notifications.Telegram.BotToken = existing.Notifications.Telegram.BotToken
		}
		line.Notifications.Telegram.ClearToken = false
		NormalizeLine(&line)
		m.cfg.Lines[idx] = line
	} else {
		if line.SOCKS5.ClearPassword {
			line.SOCKS5.Password = ""
		}
		line.SOCKS5.ClearPassword = false
		if line.Notifications.Telegram.ClearToken {
			line.Notifications.Telegram.BotToken = ""
		}
		line.Notifications.Telegram.ClearToken = false
		if err := ValidateSIPAccounts(line.SIPAccounts); err != nil {
			return LineConfig{}, err
		}
		NormalizeLine(&line)
		m.cfg.Lines = append(m.cfg.Lines, line)
	}

	if err := m.saveLocked(); err != nil {
		return LineConfig{}, err
	}
	line.HasPIN = line.PIN != ""
	line.SOCKS5.HasPassword = line.SOCKS5.Password != ""
	line.Notifications.Telegram.HasToken = line.Notifications.Telegram.BotToken != ""
	return line, nil
}

// DeleteLine removes a line by ID and persists the config.
func (m *Manager) DeleteLine(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findLineIdxLocked(id)
	if idx < 0 {
		return false
	}
	m.cfg.Lines = append(m.cfg.Lines[:idx], m.cfg.Lines[idx+1:]...)
	_ = m.saveLocked()
	return true
}

// SetLineEnabled updates a line's Enabled flag and persists the configuration to disk.
// It returns (updatedLine, found, saveErr).
func (m *Manager) SetLineEnabled(id string, enabled bool) (LineConfig, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	idx := m.findLineIdxLocked(id)
	if idx < 0 {
		return LineConfig{}, false, nil
	}
	prev := m.cfg.Lines[idx].Enabled
	if prev != enabled {
		m.cfg.Lines[idx].Enabled = enabled
		if err := m.saveLocked(); err != nil {
			m.cfg.Lines[idx].Enabled = prev
			return LineConfig{}, true, err
		}
	}
	l := m.cfg.Lines[idx]
	l.HasPIN = l.PIN != ""
	l.SOCKS5.HasPassword = l.SOCKS5.Password != ""
	l.Notifications.Telegram.HasToken = l.Notifications.Telegram.BotToken != ""
	return l, true, nil
}

// GetLine retrieves a line by ID (including its internal PIN).
func (m *Manager) GetLine(id string) (LineConfig, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	idx := m.findLineIdxLocked(id)
	if idx < 0 {
		return LineConfig{}, false
	}
	l := m.cfg.Lines[idx]
	l.HasPIN = l.PIN != ""
	l.SOCKS5.HasPassword = l.SOCKS5.Password != ""
	l.Notifications.Telegram.HasToken = l.Notifications.Telegram.BotToken != ""
	return l, true
}

// Save writes current configuration atomically to disk.
func (m *Manager) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveLocked()
}

// UpdateGlobal applies a mutation closure to the global settings safely.
func (m *Manager) UpdateGlobal(fn func(c *Config)) {
	m.mu.Lock()
	defer m.mu.Unlock()
	fn(&m.cfg)
	normalizeConfig(&m.cfg)
}

func (m *Manager) findLineIdxLocked(id string) int {
	for i := range m.cfg.Lines {
		if m.cfg.Lines[i].ID == id {
			return i
		}
	}
	return -1
}

func (m *Manager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0o750); err != nil {
		return fmt.Errorf("mkdir config dir: %w", err)
	}
	out, err := yaml.Marshal(&m.cfg)
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp := m.path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return fmt.Errorf("write temp config: %w", err)
	}
	return os.Rename(tmp, m.path)
}

// DetectPrimaryLANIPv4 returns the best-effort primary LAN IPv4 address, skipping virtual/tunnel interfaces.
func DetectPrimaryLANIPv4() string {
	skipPrefixes := []string{
		"lo", "docker", "br-", "veth", "virbr", "cni", "flannel",
		"tun", "tap", "wg", "ipsec", "vti", "tailscale", "zt", "ppp",
	}
	ifaces, err := net.Interfaces()
	if err == nil {
		for _, iface := range ifaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			name := strings.ToLower(iface.Name)
			skip := false
			for _, p := range skipPrefixes {
				if strings.HasPrefix(name, p) {
					skip = true
					break
				}
			}
			if skip {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			for _, a := range addrs {
				var ip net.IP
				switch v := a.(type) {
				case *net.IPNet:
					ip = v.IP
				case *net.IPAddr:
					ip = v.IP
				}
				if ip4 := ip.To4(); ip4 != nil && !ip4.IsLoopback() && !ip4.IsLinkLocalUnicast() {
					return ip4.String()
				}
			}
		}
	}
	conn, err := net.Dial("udp4", "1.1.1.1:80")
	if err == nil {
		defer conn.Close()
		if addr, ok := conn.LocalAddr().(*net.UDPAddr); ok {
			return addr.IP.String()
		}
	}
	return "127.0.0.1"
}
