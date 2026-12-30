export interface SIMIdentity {
  reader_id: string;
  reader_name: string;
  usb_port_path: string;
  backend: string;
  present: boolean;
  atr_hex?: string;
  iccid?: string;
  imsi?: string;
  mcc?: string;
  mnc?: string;
  mnc_len?: number;
  smsc?: string;
  usim_aid?: string;
  pin_enabled?: boolean;
  pin_tries?: number;
  is_estkme?: boolean;
  error?: string;
  probed_at?: string;
}

export type ProxyMode = 'inherit' | 'direct' | 'custom';

export type NotifyTargetMode = 'global' | 'custom' | 'both' | 'off';

export interface LineTelegramConfig {
  push_mode?: NotifyTargetMode;
  alert_mode?: NotifyTargetMode;
  bot_token?: string;
  has_token?: boolean;
  clear_token?: boolean;
  chat_id?: string;
}

export interface LineSMTPConfig {
  push_mode?: NotifyTargetMode;
  alert_mode?: NotifyTargetMode;
  to?: string;
}

export interface LineNotificationsConfig {
  telegram?: LineTelegramConfig;
  smtp?: LineSMTPConfig;
}

export interface GlobalTelegramSummary {
  enabled: boolean;
  has_token: boolean;
  chat_id: string;
  disconnect_alert: boolean;
}

export interface GlobalSMTPSummary {
  enabled: boolean;
  host: string;
  to: string;
  disconnect_alert: boolean;
}

export interface SMTPTestResult {
  ok: boolean;
  message?: string;
  error?: string;
}

export interface SOCKS5Config {
  enabled?: boolean;
  address: string;
  username?: string;
  has_password?: boolean;
  remote_dns?: string;
  ip_family?: string;
}

export interface ProxyTestResult {
  ok: boolean;
  address: string;
  target_host: string;
  tcp_ok: boolean;
  udp_associate_ok: boolean;
  udp_roundtrip_ok: boolean;
  relay_addr?: string;
  resolved_ips?: string[];
  dns_server_used?: string;
  latency_ms: number;
  message?: string;
  error?: string;
}

export interface TunnelSnapshot {
  state: 'IDLE' | 'RESOLVING_EPDG' | 'CONNECTING_IKE' | 'CONNECTED' | 'DOWN';
  epdg_fqdn: string;
  epdg_addr?: string;
  proxy_mode?: string;
  proxy_addr?: string;
  cp_mode_used?: string;
  inner_ipv4?: string;
  inner_ipv6?: string;
  pcscf?: string[];
  dns?: string[];
  reason_code?: string;
  reason_text?: string;
  established_at?: string;
  esp_packets_tx: number;
  esp_packets_rx: number;
}

export interface LineStatus {
  line_id: string;
  name: string;
  iccid: string;
  imsi: string;
  msisdn?: string;
  usb_port_path?: string;
  phase:
    | 'STOPPED'
    | 'NO_CARD'
    | 'PIN_PROBLEM'
    | 'EPDG_UNRESOLVED'
    | 'TUNNEL_SETUP'
    | 'TUNNEL_UP'
    | 'REGISTERING'
    | 'OK'
    | 'ERROR';
  reason_code?: string;
  reason_text?: string;
  retry_count: number;
  max_retries: number;
  tunnel: TunnelSnapshot;
  ims_registered: boolean;
  updated_at: string;
}

export interface SIPAccount {
  username: string;
  password?: string;
  has_password?: boolean;
}

export interface LineConfig {
  id: string;
  name: string;
  enabled: boolean;
  iccid: string;
  imsi: string;
  mcc: string;
  mnc: string;
  usb_port_path: string;
  reader_name?: string;
  has_pin: boolean;
  imei: string;
  imeisv?: string;
  user_agent?: string;
  msisdn?: string;
  smsc: string;
  epdg_override?: string;
  proxy_mode?: ProxyMode;
  socks5?: SOCKS5Config;
  notifications?: LineNotificationsConfig;
  apn: string;
  idr_mode: string;
  cp_mode: string;
  use_reauth_id: boolean;
  dedicated_port: number;
  sip_accounts: SIPAccount[];
  status: LineStatus;
}

export interface ThreadSummary {
  line_id: string;
  peer: string;
  last_body: string;
  last_status: string;
  last_at: string;
  total_count: number;
  unread_count: number;
}

export interface MessageRecord {
  id: number;
  line_id: string;
  imsi: string;
  direction: 'in' | 'out';
  peer: string;
  body: string;
  status: 'pending' | 'sent' | 'delivered' | 'failed' | 'received';
  error?: string;
  parts_total: number;
  created_at: string;
}

export interface CallRecord {
  id: number;
  line_id: string;
  imsi: string;
  direction: 'in' | 'out';
  peer: string;
  via?: 'browser' | 'sip' | '';
  status: string;
  reason?: string;
  started_at: string;
  answered_at?: string;
  ended_at?: string;
}

export interface ActiveCall {
  call_id: string;
  db_record_id?: number;
  line_id: string;
  direction: 'in' | 'out';
  peer: string;
  via: '' | 'browser' | 'sip';
  sip_user?: string;
  state: 'dialing' | 'ringing' | 'connected';
  started_at: string;
  answered_at?: string;
  elapsed_ms?: number;
  client_anchor_ms?: number;
}

export interface LogEntry {
  seq: number;
  ts: string;
  level: string;
  module?: string;
  line_id?: string;
  slot?: string;
  iccid?: string;
  imsi?: string;
  msg: string;
  attrs?: Record<string, string>;
}
