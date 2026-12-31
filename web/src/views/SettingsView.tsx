import React, { useEffect, useState } from 'react';
import { Bell, Bot, Check, CheckCircle2, Copy, Globe, KeyRound, Loader2, Mail, RefreshCw, Rss, Save, Send, Settings as SettingsIcon, Webhook, XCircle } from 'lucide-react';
import { apiFetch, useGatewayStore } from '../store/useGatewayStore';
import type { ProxyTestResult, SMTPTestResult, SOCKS5Config } from '../types';
import { DEFAULT_SIP_USER_AGENT, DEVICE_PROFILE_PRESETS } from '../utils/deviceProfile';
import { generateRandomRSSToken } from '../utils/secureRandom';
import { CredentialsModal } from './CredentialsModal';
import { useT } from '../i18n/useT';
import { SUPPORTED_LANGUAGES, normalizeLanguage, translate } from '../i18n/translations';

const DEFAULT_SOCKS5: SOCKS5Config = {
  enabled: false,
  address: '',
  username: '',
  has_password: false,
  remote_dns: '',
  ip_family: 'prefer_ipv4',
};

const MASKED_SECRET = '****************';

const ACTION_BTN_CLS =
  'inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-medium text-slate-200 transition disabled:opacity-40 disabled:pointer-events-none';

async function copyTextToClipboard(text: string): Promise<boolean> {
  if (!text) return false;
  try {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below for non-HTTPS contexts
  }
  try {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.style.position = 'fixed';
    ta.style.opacity = '0';
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand('copy');
    document.body.removeChild(ta);
    return ok;
  } catch {
    return false;
  }
}

interface SecretTokenInputProps {
  id: string;
  label: string;
  value: string;
  placeholder: string;
  generateLabel: string;
  copyLabel: string;
  copiedLabel: string;
  error?: string;
  onChange: (nextValue: string) => void;
  onFocusChange?: (focused: boolean) => void;
}

const SecretTokenInput: React.FC<SecretTokenInputProps> = ({
  id,
  label,
  value,
  placeholder,
  generateLabel,
  copyLabel,
  copiedLabel,
  error,
  onChange,
  onFocusChange,
}) => {
  const [focused, setFocused] = useState(false);
  const [copied, setCopied] = useState(false);

  const handleGenerate = () => {
    try {
      onChange(generateRandomRSSToken());
    } catch {
      // Ignore if browser crypto API is unavailable
    }
  };

  const handleCopy = async () => {
    const trimmed = value.trim();
    if (!trimmed) return;
    if (await copyTextToClipboard(trimmed)) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    }
  };

  return (
    <div>
      <div className="flex items-center justify-between gap-2 mb-1">
        <label className="text-slate-400" htmlFor={id}>
          {label}
        </label>
        <div className="flex items-center gap-1.5 shrink-0">
          <button type="button" onClick={handleGenerate} className={ACTION_BTN_CLS}>
            <RefreshCw className="w-3 h-3" />
            {generateLabel}
          </button>
          <button
            type="button"
            disabled={!value.trim()}
            onClick={handleCopy}
            className={ACTION_BTN_CLS}
          >
            {copied ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
            {copied ? copiedLabel : copyLabel}
          </button>
        </div>
      </div>
      <input
        id={id}
        type="text"
        value={focused ? value : value.length > 0 ? MASKED_SECRET : ''}
        onFocus={() => {
          setFocused(true);
          onFocusChange?.(true);
        }}
        onBlur={() => {
          setFocused(false);
          onFocusChange?.(false);
        }}
        onChange={(e) => {
          if (focused) onChange(e.target.value);
        }}
        autoComplete="off"
        autoCorrect="off"
        autoCapitalize="off"
        spellCheck={false}
        placeholder={placeholder}
        className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
      />
      {error && <p className="text-[11px] text-rose-400 mt-1">{error}</p>}
    </div>
  );
};

const normalizeSettingsPayload = (next: any) => {
  next.epdg = next.epdg || {};
  next.epdg.socks5 = { ...DEFAULT_SOCKS5, ...(next.epdg.socks5 || {}) };
  next.notifications = next.notifications || {};
  next.notifications.webhook = {
    enabled: false,
    url: '',
    secret: '',
    ...(next.notifications.webhook || {}),
  };
  next.notifications.sms_api = {
    enabled: false,
    token: '',
    ...(next.notifications.sms_api || {}),
  };
  next.notifications.rss = {
    enabled: false,
    token: '',
    sms: true,
    calls: true,
    status: true,
    ...(next.notifications.rss || {}),
  };
  next.notifications.telegram = {
    disconnect_alert: true,
    alert_repeat_interval_sec: 1800,
    alert_noise_mode: 'off',
    alert_noise_grace_sec: 60,
    alert_noise_silent: false,
    ...(next.notifications.telegram || {}),
  };
  if (typeof next.notifications.telegram.disconnect_alert !== 'boolean') {
    next.notifications.telegram.disconnect_alert = true;
  }
  if (
    typeof next.notifications.telegram.alert_repeat_interval_sec !== 'number' ||
    !Number.isFinite(next.notifications.telegram.alert_repeat_interval_sec) ||
    next.notifications.telegram.alert_repeat_interval_sec < 0
  ) {
    next.notifications.telegram.alert_repeat_interval_sec = 1800;
  }
  if (!['off', 'suppress', 'recovery_only'].includes(next.notifications.telegram.alert_noise_mode)) {
    next.notifications.telegram.alert_noise_mode = 'off';
  }
  if (
    typeof next.notifications.telegram.alert_noise_grace_sec !== 'number' ||
    !Number.isFinite(next.notifications.telegram.alert_noise_grace_sec) ||
    next.notifications.telegram.alert_noise_grace_sec < 0
  ) {
    next.notifications.telegram.alert_noise_grace_sec = 60;
  }
  if (typeof next.notifications.telegram.alert_noise_silent !== 'boolean') {
    next.notifications.telegram.alert_noise_silent = false;
  }
  next.notifications.telegram.proxy = {
    ...DEFAULT_SOCKS5,
    ...(next.notifications.telegram.proxy || {}),
  };
  next.notifications.smtp = {
    enabled: false,
    host: '',
    port: 587,
    encryption: 'starttls',
    username: '',
    has_password: false,
    from: '',
    to: '',
    disconnect_alert: true,
    alert_repeat_interval_sec: 1800,
    alert_noise_mode: 'off',
    alert_noise_grace_sec: 60,
    ...(next.notifications.smtp || {}),
  };
  if (
    typeof next.notifications.smtp.port !== 'number' ||
    !Number.isInteger(next.notifications.smtp.port) ||
    next.notifications.smtp.port < 1 ||
    next.notifications.smtp.port > 65535
  ) {
    next.notifications.smtp.port = 587;
  }
  if (!['starttls', 'tls', 'none'].includes(next.notifications.smtp.encryption)) {
    next.notifications.smtp.encryption = 'starttls';
  }
  if (typeof next.notifications.smtp.disconnect_alert !== 'boolean') {
    next.notifications.smtp.disconnect_alert = true;
  }
  if (
    typeof next.notifications.smtp.alert_repeat_interval_sec !== 'number' ||
    !Number.isFinite(next.notifications.smtp.alert_repeat_interval_sec) ||
    next.notifications.smtp.alert_repeat_interval_sec < 0
  ) {
    next.notifications.smtp.alert_repeat_interval_sec = 1800;
  }
  if (!['off', 'suppress', 'recovery_only'].includes(next.notifications.smtp.alert_noise_mode)) {
    next.notifications.smtp.alert_noise_mode = 'off';
  }
  if (
    typeof next.notifications.smtp.alert_noise_grace_sec !== 'number' ||
    !Number.isFinite(next.notifications.smtp.alert_noise_grace_sec) ||
    next.notifications.smtp.alert_noise_grace_sec < 0
  ) {
    next.notifications.smtp.alert_noise_grace_sec = 60;
  }
  next.notifications.smtp.proxy = {
    ...DEFAULT_SOCKS5,
    ...(next.notifications.smtp.proxy || {}),
  };
  return next;
};

export const SettingsView: React.FC = () => {
  const t = useT();
  const [settings, setSettings] = useState<any>(null);
  const [detectedIP, setDetectedIP] = useState('');
  const [savedMsg, setSavedMsg] = useState('');
  const [credentialsOpen, setCredentialsOpen] = useState(false);
  const [credentialMsg, setCredentialMsg] = useState('');
  const [socks5Password, setSocks5Password] = useState('');
  const [clearSocks5Password, setClearSocks5Password] = useState(false);
  const [savedWebhook, setSavedWebhook] = useState<{ enabled: boolean; url: string; secret: string }>({
    enabled: false,
    url: '',
    secret: '',
  });
  const [botToken, setBotToken] = useState('');
  const [clearBotToken, setClearBotToken] = useState(false);
  const [telegramProxyPassword, setTelegramProxyPassword] = useState('');
  const [clearTelegramProxyPassword, setClearTelegramProxyPassword] = useState(false);
  const [repeatIntervalInput, setRepeatIntervalInput] = useState('1800');
  const [telegramAlertErr, setTelegramAlertErr] = useState('');
  const [telegramNoiseGraceInput, setTelegramNoiseGraceInput] = useState('60');
  const [telegramNoiseErr, setTelegramNoiseErr] = useState('');
  const [smtpPassword, setSmtpPassword] = useState('');
  const [clearSmtpPassword, setClearSmtpPassword] = useState(false);
  const [smtpProxyPassword, setSmtpProxyPassword] = useState('');
  const [clearSmtpProxyPassword, setClearSmtpProxyPassword] = useState(false);
  const [smtpPortInput, setSmtpPortInput] = useState('587');
  const [smtpRepeatIntervalInput, setSmtpRepeatIntervalInput] = useState('1800');
  const [smtpPortErr, setSmtpPortErr] = useState('');
  const [smtpAlertErr, setSmtpAlertErr] = useState('');
  const [smtpNoiseGraceInput, setSmtpNoiseGraceInput] = useState('60');
  const [smtpNoiseErr, setSmtpNoiseErr] = useState('');
  const [testingSMTP, setTestingSMTP] = useState(false);
  const [smtpTestResult, setSmtpTestResult] = useState<SMTPTestResult | null>(null);
  const [savedRSS, setSavedRSS] = useState<{ enabled: boolean; token: string }>({ enabled: false, token: '' });
  const [rssErr, setRssErr] = useState('');
  const [rssCopied, setRssCopied] = useState(false);
  const [rssTokenFocused, setRssTokenFocused] = useState(false);
  const [savedSMSAPI, setSavedSMSAPI] = useState<{ enabled: boolean; token: string }>({ enabled: false, token: '' });
  const [smsAPIErr, setSmsAPIErr] = useState('');
  const [testingProxy, setTestingProxy] = useState(false);
  const [proxyTestResult, setProxyTestResult] = useState<ProxyTestResult | null>(null);

  useEffect(() => {
    apiFetch('/api/settings').then((d) => {
      const next = normalizeSettingsPayload(d.settings || {});
      setSettings(next);
      setRepeatIntervalInput(String(next.notifications.telegram.alert_repeat_interval_sec));
      setTelegramNoiseGraceInput(String(next.notifications.telegram.alert_noise_grace_sec));
      setSmtpPortInput(String(next.notifications.smtp.port));
      setSmtpRepeatIntervalInput(String(next.notifications.smtp.alert_repeat_interval_sec));
      setSmtpNoiseGraceInput(String(next.notifications.smtp.alert_noise_grace_sec));
      setSavedWebhook({
        enabled: !!next.notifications.webhook.enabled,
        url: String(next.notifications.webhook.url || '').trim(),
        secret: String(next.notifications.webhook.secret || '').trim(),
      });
      setSavedSMSAPI({
        enabled: !!next.notifications.sms_api.enabled,
        token: String(next.notifications.sms_api.token || '').trim(),
      });
      setSavedRSS({
        enabled: !!next.notifications.rss.enabled,
        token: String(next.notifications.rss.token || '').trim(),
      });
      setDetectedIP(d.detected_ipv4 || '');
    });
  }, []);

  if (!settings) {
    return <div className="text-xs text-slate-400 p-6">{t('settings.loading')}</div>;
  }

  const s5: SOCKS5Config = { ...DEFAULT_SOCKS5, ...(settings.epdg?.socks5 || {}) };
  const currentLanguage = normalizeLanguage(settings.language);
  const tgProxy: SOCKS5Config = {
    ...DEFAULT_SOCKS5,
    ...(settings.notifications?.telegram?.proxy || {}),
  };
  const smtpCfg = settings.notifications.smtp || {};
  const smtpProxy: SOCKS5Config = {
    ...DEFAULT_SOCKS5,
    ...(smtpCfg.proxy || {}),
  };

  const webhookCfg = settings.notifications.webhook || { enabled: false, url: '', secret: '' };
  const webhookUnsaved =
    !!webhookCfg.enabled !== savedWebhook.enabled ||
    String(webhookCfg.url || '').trim() !== savedWebhook.url ||
    String(webhookCfg.secret || '').trim() !== savedWebhook.secret;

  const smsAPICfg = settings.notifications.sms_api || {
    enabled: false,
    token: '',
  };
  const trimmedSMSAPITokenValue = String(smsAPICfg.token || '').trim();
  const smsAPIUnsaved =
    !!smsAPICfg.enabled !== savedSMSAPI.enabled || trimmedSMSAPITokenValue !== savedSMSAPI.token;

  const updateSMSAPI = (patch: Record<string, any>) => {
    setSettings({
      ...settings,
      notifications: {
        ...settings.notifications,
        sms_api: { ...smsAPICfg, ...patch },
      },
    });
  };

  const rssCfg = settings.notifications.rss || {
    enabled: false,
    token: '',
    sms: true,
    calls: true,
    status: true,
  };
  const trimmedRSSTokenValue = String(rssCfg.token || '').trim();
  const rssURL = trimmedRSSTokenValue
    ? `${window.location.origin}/api/rss?token=${encodeURIComponent(trimmedRSSTokenValue)}`
    : '';
  const rssDisplayURL = trimmedRSSTokenValue
    ? `${window.location.origin}/api/rss?token=${rssTokenFocused ? encodeURIComponent(trimmedRSSTokenValue) : MASKED_SECRET}`
    : '';
  const rssUnsaved =
    !!rssCfg.enabled !== savedRSS.enabled || trimmedRSSTokenValue !== savedRSS.token;

  const updateRSS = (patch: Record<string, any>) => {
    setSettings({
      ...settings,
      notifications: {
        ...settings.notifications,
        rss: { ...rssCfg, ...patch },
      },
    });
  };

  const handleCopyRSSLink = async () => {
    if (!rssURL) return;
    if (await copyTextToClipboard(rssURL)) {
      setRssCopied(true);
      window.setTimeout(() => setRssCopied(false), 2000);
    }
  };

  const updateSocks5 = (patch: Partial<SOCKS5Config>) => {
    setSettings({
      ...settings,
      epdg: {
        ...(settings.epdg || {}),
        socks5: { ...s5, ...patch },
      },
    });
  };

  const updateTelegramProxy = (patch: Partial<SOCKS5Config>) => {
    setSettings({
      ...settings,
      notifications: {
        ...settings.notifications,
        telegram: {
          ...settings.notifications.telegram,
          proxy: { ...tgProxy, ...patch },
        },
      },
    });
  };

  const updateSMTP = (patch: Record<string, any>) => {
    setSettings({
      ...settings,
      notifications: {
        ...settings.notifications,
        smtp: { ...smtpCfg, ...patch },
      },
    });
  };

  const updateSMTPProxy = (patch: Partial<SOCKS5Config>) => {
    setSettings({
      ...settings,
      notifications: {
        ...settings.notifications,
        smtp: {
          ...smtpCfg,
          proxy: { ...smtpProxy, ...patch },
        },
      },
    });
  };

  const handleTestSMTP = async () => {
    const trimmedPort = smtpPortInput.trim();
    const parsedPort = trimmedPort === '' ? 587 : Number(trimmedPort);
    if (!Number.isInteger(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setSmtpPortErr(t('settings.smtpPortError'));
      return;
    }
    setSmtpPortErr('');
    if (!String(smtpCfg.to || '').trim()) {
      setSmtpTestResult({
        ok: false,
        error: t('settings.smtpTestErrNoRecipient'),
      });
      return;
    }
    setTestingSMTP(true);
    setSmtpTestResult(null);
    try {
      const res = await apiFetch<SMTPTestResult>('/api/smtp/test', {
        method: 'POST',
        body: JSON.stringify({
          host: smtpCfg.host || '',
          port: parsedPort,
          encryption: smtpCfg.encryption || 'starttls',
          username: smtpCfg.username || '',
          password: smtpPassword,
          clear_password: clearSmtpPassword,
          from: smtpCfg.from || '',
          to: smtpCfg.to || '',
          proxy: { ...smtpProxy, password: smtpProxyPassword },
          clear_proxy_password: clearSmtpProxyPassword,
        }),
      });
      setSmtpTestResult(res);
    } catch (err: any) {
      setSmtpTestResult({
        ok: false,
        error: err.message || t('settings.smtpTestFailed'),
      });
    } finally {
      setTestingSMTP(false);
    }
  };

  const handleTestGlobalProxy = async () => {
    setTestingProxy(true);
    setProxyTestResult(null);
    try {
      const res = await apiFetch<ProxyTestResult>('/api/proxy/test', {
        method: 'POST',
        body: JSON.stringify({
          scope: 'global',
          address: s5.address || '',
          username: s5.username || '',
          password: socks5Password,
          clear_password: clearSocks5Password,
          remote_dns: s5.remote_dns || '',
          ip_family: s5.ip_family || 'prefer_ipv4',
        }),
      });
      setProxyTestResult(res);
    } catch (err: any) {
      setProxyTestResult({
        ok: false,
        address: s5.address || '',
        target_host: '',
        tcp_ok: false,
        udp_associate_ok: false,
        udp_roundtrip_ok: false,
        latency_ms: 0,
        error: err.message || t('overview.err.testRequestFailed'),
      });
    } finally {
      setTestingProxy(false);
    }
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setSavedMsg('');
    setCredentialMsg('');
    const smsAPI = settings.notifications.sms_api || { enabled: false, token: '' };
    const trimmedSMSAPIToken = String(smsAPI.token || '').trim();
    if (/\s/.test(trimmedSMSAPIToken)) {
      setSmsAPIErr(t('settings.smsAPIErrInvalidToken'));
      return;
    }
    if (smsAPI.enabled && !trimmedSMSAPIToken) {
      setSmsAPIErr(t('settings.smsAPIErrEmptyToken'));
      return;
    }
    setSmsAPIErr('');
    const rss = settings.notifications.rss || { enabled: false, token: '', sms: true, calls: true, status: true };
    const trimmedRSSToken = String(rss.token || '').trim();
    if (/\s/.test(trimmedRSSToken)) {
      setRssErr(t('settings.rssErrInvalidToken'));
      return;
    }
    if (rss.enabled && !trimmedRSSToken) {
      setRssErr(t('settings.rssErrEmptyToken'));
      return;
    }
    setRssErr('');
    const trimmedRepeat = repeatIntervalInput.trim();
    const parsedRepeatSec = trimmedRepeat === '' ? 1800 : Number(trimmedRepeat);
    if (!Number.isInteger(parsedRepeatSec) || parsedRepeatSec < 0) {
      setTelegramAlertErr(t('settings.telegramRepeatIntervalError'));
      return;
    }
    setTelegramAlertErr('');
    const trimmedTGNoise = telegramNoiseGraceInput.trim();
    const parsedTGNoiseSec = trimmedTGNoise === '' ? 60 : Number(trimmedTGNoise);
    if (!Number.isInteger(parsedTGNoiseSec) || parsedTGNoiseSec < 0) {
      setTelegramNoiseErr(t('settings.alertNoiseGraceError'));
      return;
    }
    setTelegramNoiseErr('');
    const trimmedSMTPPort = smtpPortInput.trim();
    const parsedSMTPPort = trimmedSMTPPort === '' ? 587 : Number(trimmedSMTPPort);
    if (!Number.isInteger(parsedSMTPPort) || parsedSMTPPort < 1 || parsedSMTPPort > 65535) {
      setSmtpPortErr(t('settings.smtpPortError'));
      return;
    }
    setSmtpPortErr('');
    const trimmedSMTPRepeat = smtpRepeatIntervalInput.trim();
    const parsedSMTPRepeatSec = trimmedSMTPRepeat === '' ? 1800 : Number(trimmedSMTPRepeat);
    if (!Number.isInteger(parsedSMTPRepeatSec) || parsedSMTPRepeatSec < 0) {
      setSmtpAlertErr(t('settings.telegramRepeatIntervalError'));
      return;
    }
    setSmtpAlertErr('');
    const trimmedSMTPNoise = smtpNoiseGraceInput.trim();
    const parsedSMTPNoiseSec = trimmedSMTPNoise === '' ? 60 : Number(trimmedSMTPNoise);
    if (!Number.isInteger(parsedSMTPNoiseSec) || parsedSMTPNoiseSec < 0) {
      setSmtpNoiseErr(t('settings.alertNoiseGraceError'));
      return;
    }
    setSmtpNoiseErr('');
    const d = await apiFetch('/api/settings', {
      method: 'PUT',
      body: JSON.stringify({
        language: settings.language,
        advertise_address: settings.server.advertise_address,
        sip: settings.sip,
        epdg_socks5: {
          enabled: !!s5.enabled,
          address: s5.address || '',
          username: s5.username || '',
          password: socks5Password,
          clear_password: clearSocks5Password,
          remote_dns: s5.remote_dns || '',
          ip_family: s5.ip_family || 'prefer_ipv4',
        },
        notifications: {
          ...settings.notifications,
          webhook: {
            enabled: !!settings.notifications.webhook.enabled,
            url: String(settings.notifications.webhook.url || '').trim(),
            secret: String(settings.notifications.webhook.secret || '').trim(),
            incoming_sms: settings.notifications.webhook.incoming_sms,
            incoming_call: settings.notifications.webhook.incoming_call,
          },
          sms_api: {
            enabled: !!smsAPI.enabled,
            token: trimmedSMSAPIToken,
          },
          rss: {
            enabled: !!rss.enabled,
            token: trimmedRSSToken,
            sms: !!rss.sms,
            calls: !!rss.calls,
            status: !!rss.status,
          },
          telegram: {
            ...settings.notifications.telegram,
            bot_token: botToken,
            clear_token: clearBotToken,
            disconnect_alert: !!settings.notifications.telegram.disconnect_alert,
            alert_repeat_interval_sec: parsedRepeatSec,
            alert_noise_mode: settings.notifications.telegram.alert_noise_mode || 'off',
            alert_noise_grace_sec: parsedTGNoiseSec,
            alert_noise_silent: !!settings.notifications.telegram.alert_noise_silent,
            clear_proxy_password: clearTelegramProxyPassword,
            proxy: { ...tgProxy, password: telegramProxyPassword },
          },
          smtp: {
            enabled: !!smtpCfg.enabled,
            host: String(smtpCfg.host || '').trim(),
            port: parsedSMTPPort,
            encryption: smtpCfg.encryption || 'starttls',
            username: String(smtpCfg.username || '').trim(),
            password: smtpPassword,
            clear_password: clearSmtpPassword,
            from: String(smtpCfg.from || '').trim(),
            to: String(smtpCfg.to || '').trim(),
            disconnect_alert: !!smtpCfg.disconnect_alert,
            alert_repeat_interval_sec: parsedSMTPRepeatSec,
            alert_noise_mode: smtpCfg.alert_noise_mode || 'off',
            alert_noise_grace_sec: parsedSMTPNoiseSec,
            clear_proxy_password: clearSmtpProxyPassword,
            proxy: { ...smtpProxy, password: smtpProxyPassword },
          },
        },
        logging: settings.logging,
      }),
    });
    const next = normalizeSettingsPayload(d.settings || {});
    setSettings(next);
    setRepeatIntervalInput(String(next.notifications.telegram.alert_repeat_interval_sec));
    setSmtpPortInput(String(next.notifications.smtp.port));
    setSmtpRepeatIntervalInput(String(next.notifications.smtp.alert_repeat_interval_sec));
    setSavedWebhook({
      enabled: !!next.notifications.webhook.enabled,
      url: String(next.notifications.webhook.url || '').trim(),
      secret: String(next.notifications.webhook.secret || '').trim(),
    });
    setSavedSMSAPI({
      enabled: !!next.notifications.sms_api.enabled,
      token: String(next.notifications.sms_api.token || '').trim(),
    });
    setSavedRSS({
      enabled: !!next.notifications.rss.enabled,
      token: String(next.notifications.rss.token || '').trim(),
    });
    setSocks5Password('');
    setClearSocks5Password(false);
    setBotToken('');
    setClearBotToken(false);
    setTelegramProxyPassword('');
    setClearTelegramProxyPassword(false);
    setSmtpPassword('');
    setClearSmtpPassword(false);
    setSmtpProxyPassword('');
    setClearSmtpProxyPassword(false);
    useGatewayStore
      .getState()
      .setDefaultUserAgent(next.sip?.default_user_agent || DEFAULT_SIP_USER_AGENT);
    useGatewayStore.getState().setGlobalSocks5(next.epdg.socks5);
    useGatewayStore.getState().setGlobalTelegram({
      enabled: Boolean(next.notifications.telegram.enabled),
      has_token: Boolean(next.notifications.telegram.has_token),
      chat_id: String(next.notifications.telegram.chat_id || ''),
      disconnect_alert: Boolean(next.notifications.telegram.disconnect_alert),
    });
    useGatewayStore.getState().setGlobalSMTP({
      enabled: Boolean(next.notifications.smtp.enabled),
      host: String(next.notifications.smtp.host || ''),
      to: String(next.notifications.smtp.to || ''),
      disconnect_alert: Boolean(next.notifications.smtp.disconnect_alert),
    });
    const nextLanguage = normalizeLanguage(next.language);
    if (nextLanguage !== useGatewayStore.getState().language) {
      useGatewayStore.getState().setLanguage(nextLanguage);
    }
    setSavedMsg(translate(nextLanguage, 'settings.saved'));
  };

  return (
    <>
      {credentialMsg && (
        <div
          role="status"
          className="max-w-3xl mb-4 rounded-xl border border-emerald-500/30 bg-emerald-500/10 px-4 py-3 text-xs text-emerald-300"
        >
          {credentialMsg}
        </div>
      )}

      <form onSubmit={handleSave} className="max-w-3xl space-y-6">
        <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-6 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="w-10 h-10 rounded-xl bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center shrink-0">
              <KeyRound className="w-5 h-5 text-indigo-400" />
            </div>
            <div>
              <h2 className="text-base font-semibold text-white">{t('settings.accountTitle')}</h2>
              <p className="text-xs text-slate-400 mt-1">
                {t('settings.accountDesc')}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={() => {
              setCredentialMsg('');
              setCredentialsOpen(true);
            }}
            className="inline-flex items-center justify-center gap-1.5 px-4 py-2.5 rounded-xl border border-slate-700 bg-slate-800 hover:bg-slate-700 text-xs font-semibold text-slate-100 transition shrink-0"
          >
            <KeyRound className="w-4 h-4" />
            {t('settings.changeCredentials')}
          </button>
        </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white">{t('settings.languageTitle')}</h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="text-slate-400 block mb-1" htmlFor="settings-language">
              {t('settings.languageLabel')}
            </label>
            <select
              id="settings-language"
              value={currentLanguage}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  language: e.target.value,
                })
              }
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
            >
              {SUPPORTED_LANGUAGES.map((lang) => (
                <option key={lang.value} value={lang.value}>
                  {lang.label}
                </option>
              ))}
            </select>
            <p className="text-[11px] text-slate-500 mt-1">{t('settings.languageHelp')}</p>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-6 space-y-4">
        <h2 className="text-base font-semibold text-white flex items-center gap-2">
          <SettingsIcon className="w-5 h-5 text-indigo-400" />
          {t('settings.sipTitle')}
        </h2>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="text-slate-400 block mb-1">
              {t('settings.advertiseLabel', { ip: detectedIP })}
            </label>
            <input
              value={settings.server.advertise_address || ''}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  server: { ...settings.server, advertise_address: e.target.value },
                })
              }
              placeholder={t('settings.advertisePlaceholder', { ip: detectedIP })}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
            />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">{t('settings.routingMode')}</label>
            <select
              value={settings.sip.routing_mode || 'both'}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  sip: { ...settings.sip, routing_mode: e.target.value },
                })
              }
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
            >
              <option value="both">{t('settings.routingBoth')}</option>
              <option value="account">{t('settings.routingAccount')}</option>
              <option value="port_block">{t('settings.routingPort')}</option>
            </select>
          </div>
          <div>
            <label className="text-slate-400 block mb-1">
              {t('settings.uaLabel')}
            </label>
            <input
              list="global-ua-presets"
              value={settings.sip.default_user_agent || ''}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  sip: { ...settings.sip, default_user_agent: e.target.value },
                })
              }
              placeholder={DEFAULT_SIP_USER_AGENT}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
            />
            <datalist id="global-ua-presets">
              {DEVICE_PROFILE_PRESETS.map((preset) => (
                <option key={preset.tac} value={preset.userAgent}>
                  {preset.label}
                </option>
              ))}
            </datalist>
          </div>
          <div>
            <label className="text-slate-400 block mb-1">{t('settings.logLevel')}</label>
            <select
              value={settings.logging.level || 'info'}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  logging: { ...settings.logging, level: e.target.value },
                })
              }
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
            >
              <option value="info">{t('settings.logInfo')}</option>
              <option value="debug">{t('settings.logDebug')}</option>
              <option value="warn">WARN</option>
            </select>
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-white flex items-center gap-2">
              <Globe className="w-4 h-4 text-indigo-400" />
              {t('settings.socksTitle')}
            </h3>
            <p className="text-[11px] text-slate-400 mt-1">
              {t('settings.socksDesc')}
            </p>
          </div>
          <label className="inline-flex items-center gap-2 text-xs text-slate-200 font-medium shrink-0">
            <input
              type="checkbox"
              checked={!!s5.enabled}
              onChange={(e) => updateSocks5({ enabled: e.target.checked })}
            />
            {t('settings.socksEnable')}
          </label>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div>
            <label className="text-slate-400 block mb-1">{t('settings.proxyAddress')}</label>
            <input
              value={s5.address || ''}
              onChange={(e) => updateSocks5({ address: e.target.value })}
              placeholder={t('overview.modal.proxyAddressPlaceholder')}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
            />
          </div>
          <div>
            <label className="text-slate-400 block mb-1">{t('settings.family')}</label>
            <select
              value={s5.ip_family || 'prefer_ipv4'}
              onChange={(e) => updateSocks5({ ip_family: e.target.value })}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
            >
              <option value="prefer_ipv4">{t('settings.prefer4')}</option>
              <option value="prefer_ipv6">{t('settings.prefer6')}</option>
              <option value="ipv4_only">{t('settings.ipv4Only')}</option>
              <option value="ipv6_only">{t('settings.ipv6Only')}</option>
            </select>
          </div>
          <div>
            <label className="text-slate-400 block mb-1">{t('settings.usernameOptional')}</label>
            <input
              value={s5.username || ''}
              onChange={(e) => updateSocks5({ username: e.target.value })}
              placeholder={t('settings.noAuthPlaceholder')}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
            />
          </div>
          <div>
            <div className="flex items-center justify-between mb-1">
              <label className="text-slate-400">{t('settings.passwordOptional')}</label>
              {s5.has_password && (
                <button
                  type="button"
                  onClick={() => {
                    setClearSocks5Password(!clearSocks5Password);
                    if (!clearSocks5Password) setSocks5Password('');
                  }}
                  className={`text-[11px] transition ${
                    clearSocks5Password ? 'text-amber-300' : 'text-slate-400 hover:text-rose-300'
                  }`}
                >
                  {clearSocks5Password ? t('settings.cancelClear') : t('settings.clearSaved')}
                </button>
              )}
            </div>
            <input
              type="password"
              value={socks5Password}
              disabled={clearSocks5Password}
              onChange={(e) => {
                setSocks5Password(e.target.value);
                if (clearSocks5Password) setClearSocks5Password(false);
              }}
              placeholder={
                clearSocks5Password
                  ? t('settings.clearOnSave')
                  : s5.has_password
                    ? t('settings.savedKeep')
                    : t('settings.noAuthPlaceholder')
              }
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
            />
          </div>
          <div className="sm:col-span-2">
            <label className="text-slate-400 block mb-1">{t('settings.remoteDns')}</label>
            <input
              value={s5.remote_dns || ''}
              onChange={(e) => updateSocks5({ remote_dns: e.target.value })}
              placeholder={t('settings.remoteDnsPlaceholder')}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
            />
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-3 pt-1">
          <button
            type="button"
            disabled={testingProxy}
            onClick={handleTestGlobalProxy}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 transition disabled:opacity-60"
          >
            {testingProxy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Globe className="w-3.5 h-3.5 text-indigo-400" />}
            {testingProxy ? t('settings.testing') : t('settings.test')}
          </button>
          <span className="text-[11px] text-slate-500">
            {t('settings.testHint')}
          </span>
        </div>

        {proxyTestResult && (
          <div
            className={`rounded-lg border p-3 text-xs space-y-2 ${
              proxyTestResult.ok
                ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
            }`}
          >
            <div className="flex items-start justify-between gap-2">
              <div className="flex items-center gap-1.5 font-medium">
                {proxyTestResult.ok ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                ) : (
                  <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                )}
                <span>{proxyTestResult.ok ? proxyTestResult.message : proxyTestResult.error}</span>
              </div>
              {proxyTestResult.latency_ms > 0 && (
                <span className="font-mono text-[11px] shrink-0">{proxyTestResult.latency_ms} ms</span>
              )}
            </div>
            <div className="flex flex-wrap gap-2 text-[11px] font-mono">
              <span className={`px-2 py-0.5 rounded border ${proxyTestResult.tcp_ok ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-rose-500/40 bg-rose-500/10 text-rose-300'}`}>
                {t('settings.tcpAuth', { value: proxyTestResult.tcp_ok ? 'OK' : 'FAIL' })}
              </span>
              <span className={`px-2 py-0.5 rounded border ${proxyTestResult.udp_associate_ok ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-rose-500/40 bg-rose-500/10 text-rose-300'}`}>
                UDP ASSOCIATE: {proxyTestResult.udp_associate_ok ? 'OK' : 'FAIL'}
              </span>
              <span className={`px-2 py-0.5 rounded border ${proxyTestResult.udp_roundtrip_ok ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300' : 'border-rose-500/40 bg-rose-500/10 text-rose-300'}`}>
                {t('settings.udpRoundtrip', { value: proxyTestResult.udp_roundtrip_ok ? 'OK' : 'FAIL' })}
              </span>
              {proxyTestResult.relay_addr && (
                <span className="px-2 py-0.5 rounded border border-slate-700 bg-slate-900/70 text-slate-300">
                  {t('settings.relay', { addr: proxyTestResult.relay_addr })}
                </span>
              )}
              {proxyTestResult.resolved_ips && proxyTestResult.resolved_ips.length > 0 && (
                <span className="px-2 py-0.5 rounded border border-slate-700 bg-slate-900/70 text-slate-300">
                  {t('settings.resolved', { ips: proxyTestResult.resolved_ips.join(', ') })}
                </span>
              )}
            </div>
          </div>
        )}
      </div>

      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-6 space-y-4">
        <h3 className="text-sm font-semibold text-white flex items-center gap-2">
          <Bell className="w-4 h-4 text-indigo-400" />
          {t('settings.notifyTitle')}
        </h3>

        <div className="space-y-4 text-xs">
          {/* Telegram */}
          <section className="rounded-xl border border-slate-800 bg-slate-950/40 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-2.5 border-b border-slate-800/80">
              <h4 className="text-xs font-semibold text-white flex items-center gap-2">
                <Bot className="w-4 h-4 text-sky-400" />
                {t('settings.telegramSectionTitle')}
              </h4>
              <label className="inline-flex items-center gap-2 text-xs text-slate-200 font-medium shrink-0">
                <input
                  type="checkbox"
                  checked={!!settings.notifications.telegram.enabled}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      notifications: {
                        ...settings.notifications,
                        telegram: { ...settings.notifications.telegram, enabled: e.target.checked },
                      },
                    })
                  }
                />
                {t('settings.enableTelegram')}
              </label>
            </div>

            <div>
              <label className="text-slate-400 block mb-1" htmlFor="telegram-api-url-input">
                {t('settings.telegramApiUrl')}
              </label>
              <input
                id="telegram-api-url-input"
                value={settings.notifications.telegram.api_url || ''}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    notifications: {
                      ...settings.notifications,
                      telegram: { ...settings.notifications.telegram, api_url: e.target.value },
                    },
                  })
                }
                placeholder="https://api.telegram.org"
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
              />
              <p className="text-[11px] text-slate-400 mt-1">
                {t('settings.telegramApiDesc')}
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-400">{t('settings.botToken')}</label>
                  {settings.notifications.telegram.has_token && (
                    <button
                      type="button"
                      onClick={() => {
                        setClearBotToken(!clearBotToken);
                        if (!clearBotToken) setBotToken('');
                      }}
                      className={`text-[11px] transition ${
                        clearBotToken ? 'text-amber-300' : 'text-slate-400 hover:text-rose-300'
                      }`}
                    >
                      {clearBotToken ? t('settings.cancelClearToken') : t('settings.clearToken')}
                    </button>
                  )}
                </div>
                <input
                  type="password"
                  value={botToken}
                  onChange={(e) => {
                    setBotToken(e.target.value);
                    if (clearBotToken) setClearBotToken(false);
                  }}
                  disabled={clearBotToken}
                  autoComplete="new-password"
                  placeholder={
                    clearBotToken
                      ? t('settings.tokenClearOnSave')
                      : settings.notifications.telegram.has_token
                        ? t('settings.savedKeep')
                        : t('settings.botToken')
                  }
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1" htmlFor="telegram-chat-id-input">
                  {t('settings.telegramChatId')}
                </label>
                <input
                  id="telegram-chat-id-input"
                  value={settings.notifications.telegram.chat_id || ''}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      notifications: {
                        ...settings.notifications,
                        telegram: { ...settings.notifications.telegram, chat_id: e.target.value },
                      },
                    })
                  }
                  placeholder="Chat ID"
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
            </div>

            <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 space-y-2">
              <label className="flex items-center gap-2 text-slate-200 font-medium">
                <input
                  type="checkbox"
                  checked={!!settings.notifications.telegram.disconnect_alert}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      notifications: {
                        ...settings.notifications,
                        telegram: {
                          ...settings.notifications.telegram,
                          disconnect_alert: e.target.checked,
                        },
                      },
                    })
                  }
                />
                {t('settings.telegramDisconnectAlert')}
              </label>
              <p className="text-[11px] text-slate-400">
                {t('settings.telegramDisconnectAlertDesc')}
              </p>
              <div>
                <label className="text-slate-400 block mb-1" htmlFor="telegram-alert-repeat-interval">
                  {t('settings.telegramRepeatInterval')}
                </label>
                <input
                  id="telegram-alert-repeat-interval"
                  type="number"
                  min={0}
                  step={1}
                  disabled={!settings.notifications.telegram.disconnect_alert}
                  value={repeatIntervalInput}
                  onChange={(e) => {
                    setRepeatIntervalInput(e.target.value);
                    if (telegramAlertErr) setTelegramAlertErr('');
                  }}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                />
                <p className="text-[11px] text-slate-500 mt-1">
                  {t('settings.telegramRepeatIntervalHelp')}
                </p>
                {telegramAlertErr && (
                  <p className="text-[11px] text-rose-400 mt-1">{telegramAlertErr}</p>
                )}
              </div>
              <div className="pt-2 border-t border-slate-800/70 space-y-2">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="text-slate-400 block mb-1" htmlFor="telegram-alert-noise-mode">
                      {t('settings.alertNoiseMode')}
                    </label>
                    <select
                      id="telegram-alert-noise-mode"
                      disabled={!settings.notifications.telegram.disconnect_alert}
                      value={settings.notifications.telegram.alert_noise_mode || 'off'}
                      onChange={(e) =>
                        setSettings({
                          ...settings,
                          notifications: {
                            ...settings.notifications,
                            telegram: {
                              ...settings.notifications.telegram,
                              alert_noise_mode: e.target.value,
                            },
                          },
                        })
                      }
                      className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100 disabled:opacity-50"
                    >
                      <option value="off">{t('settings.alertNoiseModeOff')}</option>
                      <option value="suppress">{t('settings.alertNoiseModeSuppress')}</option>
                      <option value="recovery_only">{t('settings.alertNoiseModeRecoveryOnly')}</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-slate-400 block mb-1" htmlFor="telegram-alert-noise-grace">
                      {t('settings.alertNoiseGrace')}
                    </label>
                    <input
                      id="telegram-alert-noise-grace"
                      type="number"
                      min={0}
                      step={1}
                      disabled={
                        !settings.notifications.telegram.disconnect_alert ||
                        (settings.notifications.telegram.alert_noise_mode || 'off') === 'off'
                      }
                      value={telegramNoiseGraceInput}
                      onChange={(e) => {
                        setTelegramNoiseGraceInput(e.target.value);
                        if (telegramNoiseErr) setTelegramNoiseErr('');
                      }}
                      className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                    />
                  </div>
                </div>
                <p className="text-[11px] text-slate-500">
                  {t('settings.alertNoiseGraceHelp')}
                </p>
                {telegramNoiseErr && (
                  <p className="text-[11px] text-rose-400">{telegramNoiseErr}</p>
                )}
                <div className="space-y-1">
                  <label
                    className={`flex items-center gap-2 ${
                      !settings.notifications.telegram.disconnect_alert ||
                      settings.notifications.telegram.alert_noise_mode !== 'recovery_only'
                        ? 'text-slate-500'
                        : 'text-slate-200'
                    }`}
                  >
                    <input
                      type="checkbox"
                      disabled={
                        !settings.notifications.telegram.disconnect_alert ||
                        settings.notifications.telegram.alert_noise_mode !== 'recovery_only'
                      }
                      checked={!!settings.notifications.telegram.alert_noise_silent}
                      onChange={(e) =>
                        setSettings({
                          ...settings,
                          notifications: {
                            ...settings.notifications,
                            telegram: {
                              ...settings.notifications.telegram,
                              alert_noise_silent: e.target.checked,
                            },
                          },
                        })
                      }
                    />
                    {t('settings.telegramAlertNoiseSilent')}
                  </label>
                  <p className="text-[11px] text-slate-500">
                    {t('settings.telegramAlertNoiseSilentHelp')}
                  </p>
                </div>
              </div>
            </div>

            <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 space-y-2">
              <label className="flex items-center gap-2 text-slate-200 font-medium">
                <input
                  type="checkbox"
                  checked={!!tgProxy.enabled}
                  onChange={(e) => updateTelegramProxy({ enabled: e.target.checked })}
                />
                {t('settings.telegramProxyEnable')}
              </label>
              <p className="text-[11px] text-slate-400">
                {t('settings.telegramProxyDesc')}
              </p>
              <input
                value={tgProxy.address || ''}
                onChange={(e) => updateTelegramProxy({ address: e.target.value })}
                placeholder={t('settings.telegramProxyAddressPlaceholder')}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
              />
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <div>
                  <label className="text-slate-400 block mb-1">{t('settings.proxyUsernameOptional')}</label>
                  <input
                    value={tgProxy.username || ''}
                    onChange={(e) => updateTelegramProxy({ username: e.target.value })}
                    placeholder={t('settings.proxyUsernameOptional')}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-slate-400">{t('settings.proxyPasswordOptional')}</label>
                    {tgProxy.has_password && (
                      <button
                        type="button"
                        onClick={() => {
                          setClearTelegramProxyPassword(!clearTelegramProxyPassword);
                          if (!clearTelegramProxyPassword) setTelegramProxyPassword('');
                        }}
                        className={`text-[11px] transition ${
                          clearTelegramProxyPassword
                            ? 'text-amber-300'
                            : 'text-slate-400 hover:text-rose-300'
                        }`}
                      >
                        {clearTelegramProxyPassword
                          ? t('settings.cancelClearProxyPassword')
                          : t('settings.clearProxyPassword')}
                      </button>
                    )}
                  </div>
                  <input
                    type="password"
                    value={telegramProxyPassword}
                    onChange={(e) => {
                      setTelegramProxyPassword(e.target.value);
                      if (clearTelegramProxyPassword) setClearTelegramProxyPassword(false);
                    }}
                    disabled={clearTelegramProxyPassword}
                    autoComplete="new-password"
                    placeholder={
                      clearTelegramProxyPassword
                        ? t('settings.clearOnSave')
                        : tgProxy.has_password
                          ? t('settings.savedKeep')
                          : t('settings.proxyPasswordOptional')
                    }
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                  />
                </div>
              </div>
            </div>
          </section>

          {/* SMTP email */}
          <section className="rounded-xl border border-slate-800 bg-slate-950/40 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-2.5 border-b border-slate-800/80">
              <h4 className="text-xs font-semibold text-white flex items-center gap-2">
                <Mail className="w-4 h-4 text-emerald-400" />
                {t('settings.smtpSectionTitle')}
              </h4>
              <label className="inline-flex items-center gap-2 text-xs text-slate-200 font-medium shrink-0">
                <input
                  type="checkbox"
                  checked={!!smtpCfg.enabled}
                  onChange={(e) => updateSMTP({ enabled: e.target.checked })}
                />
                {t('settings.enableSMTP')}
              </label>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2">
                <label className="text-slate-400 block mb-1" htmlFor="smtp-host-input">
                  {t('settings.smtpHost')}
                </label>
                <input
                  id="smtp-host-input"
                  value={smtpCfg.host || ''}
                  onChange={(e) => updateSMTP({ host: e.target.value })}
                  placeholder="smtp.example.com"
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1" htmlFor="smtp-port-input">
                  {t('settings.smtpPort')}
                </label>
                <input
                  id="smtp-port-input"
                  type="number"
                  min={1}
                  max={65535}
                  step={1}
                  value={smtpPortInput}
                  onChange={(e) => {
                    setSmtpPortInput(e.target.value);
                    if (smtpPortErr) setSmtpPortErr('');
                  }}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
                {smtpPortErr && (
                  <p className="text-[11px] text-rose-400 mt-1">{smtpPortErr}</p>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div>
                <label className="text-slate-400 block mb-1" htmlFor="smtp-encryption-select">
                  {t('settings.smtpEncryption')}
                </label>
                <select
                  id="smtp-encryption-select"
                  value={smtpCfg.encryption || 'starttls'}
                  onChange={(e) => {
                    const nextEnc = e.target.value;
                    updateSMTP({ encryption: nextEnc });
                    if (nextEnc === 'tls' && smtpPortInput.trim() === '587') {
                      setSmtpPortInput('465');
                    } else if (nextEnc === 'starttls' && smtpPortInput.trim() === '465') {
                      setSmtpPortInput('587');
                    }
                  }}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                >
                  <option value="starttls">{t('settings.smtpEncStartTLS')}</option>
                  <option value="tls">{t('settings.smtpEncTLS')}</option>
                  <option value="none">{t('settings.smtpEncNone')}</option>
                </select>
              </div>
              <div>
                <label className="text-slate-400 block mb-1" htmlFor="smtp-username-input">
                  {t('settings.smtpUsername')}
                </label>
                <input
                  id="smtp-username-input"
                  value={smtpCfg.username || ''}
                  onChange={(e) => updateSMTP({ username: e.target.value })}
                  placeholder={t('settings.noAuthPlaceholder')}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-400" htmlFor="smtp-password-input">
                    {t('settings.smtpPassword')}
                  </label>
                  {smtpCfg.has_password && (
                    <button
                      type="button"
                      onClick={() => {
                        setClearSmtpPassword(!clearSmtpPassword);
                        if (!clearSmtpPassword) setSmtpPassword('');
                      }}
                      className={`text-[11px] transition ${
                        clearSmtpPassword ? 'text-amber-300' : 'text-slate-400 hover:text-rose-300'
                      }`}
                    >
                      {clearSmtpPassword ? t('settings.cancelClear') : t('settings.clearSaved')}
                    </button>
                  )}
                </div>
                <input
                  id="smtp-password-input"
                  type="password"
                  value={smtpPassword}
                  onChange={(e) => {
                    setSmtpPassword(e.target.value);
                    if (clearSmtpPassword) setClearSmtpPassword(false);
                  }}
                  disabled={clearSmtpPassword}
                  autoComplete="new-password"
                  placeholder={
                    clearSmtpPassword
                      ? t('settings.clearOnSave')
                      : smtpCfg.has_password
                        ? t('settings.savedKeep')
                        : t('settings.noAuthPlaceholder')
                  }
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                />
              </div>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="text-slate-400 block mb-1" htmlFor="smtp-from-input">
                  {t('settings.smtpFrom')}
                </label>
                <input
                  id="smtp-from-input"
                  value={smtpCfg.from || ''}
                  onChange={(e) => updateSMTP({ from: e.target.value })}
                  placeholder={t('settings.smtpFromPlaceholder')}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1" htmlFor="smtp-to-input">
                  {t('settings.smtpTo')}
                </label>
                <input
                  id="smtp-to-input"
                  value={smtpCfg.to || ''}
                  onChange={(e) => updateSMTP({ to: e.target.value })}
                  placeholder="alerts@example.com"
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
                <p className="text-[11px] text-slate-500 mt-1">{t('settings.smtpToDesc')}</p>
              </div>
            </div>

            <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 space-y-2">
              <label className="flex items-center gap-2 text-slate-200 font-medium">
                <input
                  type="checkbox"
                  checked={!!smtpCfg.disconnect_alert}
                  onChange={(e) => updateSMTP({ disconnect_alert: e.target.checked })}
                />
                {t('settings.telegramDisconnectAlert')}
              </label>
              <p className="text-[11px] text-slate-400">
                {t('settings.smtpDisconnectAlertDesc')}
              </p>
              <div>
                <label className="text-slate-400 block mb-1" htmlFor="smtp-alert-repeat-interval">
                  {t('settings.telegramRepeatInterval')}
                </label>
                <input
                  id="smtp-alert-repeat-interval"
                  type="number"
                  min={0}
                  step={1}
                  disabled={!smtpCfg.disconnect_alert}
                  value={smtpRepeatIntervalInput}
                  onChange={(e) => {
                    setSmtpRepeatIntervalInput(e.target.value);
                    if (smtpAlertErr) setSmtpAlertErr('');
                  }}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                />
                <p className="text-[11px] text-slate-500 mt-1">
                  {t('settings.telegramRepeatIntervalHelp')}
                </p>
                {smtpAlertErr && (
                  <p className="text-[11px] text-rose-400 mt-1">{smtpAlertErr}</p>
                )}
              </div>
              <div className="pt-2 border-t border-slate-800/70 space-y-2">
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label className="text-slate-400 block mb-1" htmlFor="smtp-alert-noise-mode">
                      {t('settings.alertNoiseMode')}
                    </label>
                    <select
                      id="smtp-alert-noise-mode"
                      disabled={!smtpCfg.disconnect_alert}
                      value={smtpCfg.alert_noise_mode || 'off'}
                      onChange={(e) => updateSMTP({ alert_noise_mode: e.target.value })}
                      className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100 disabled:opacity-50"
                    >
                      <option value="off">{t('settings.alertNoiseModeOff')}</option>
                      <option value="suppress">{t('settings.alertNoiseModeSuppress')}</option>
                      <option value="recovery_only">{t('settings.alertNoiseModeRecoveryOnly')}</option>
                    </select>
                  </div>
                  <div>
                    <label className="text-slate-400 block mb-1" htmlFor="smtp-alert-noise-grace">
                      {t('settings.alertNoiseGrace')}
                    </label>
                    <input
                      id="smtp-alert-noise-grace"
                      type="number"
                      min={0}
                      step={1}
                      disabled={
                        !smtpCfg.disconnect_alert || (smtpCfg.alert_noise_mode || 'off') === 'off'
                      }
                      value={smtpNoiseGraceInput}
                      onChange={(e) => {
                        setSmtpNoiseGraceInput(e.target.value);
                        if (smtpNoiseErr) setSmtpNoiseErr('');
                      }}
                      className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                    />
                  </div>
                </div>
                <p className="text-[11px] text-slate-500">
                  {t('settings.alertNoiseGraceHelp')}
                </p>
                {smtpNoiseErr && (
                  <p className="text-[11px] text-rose-400">{smtpNoiseErr}</p>
                )}
              </div>
            </div>

            <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 space-y-2">
              <label className="flex items-center gap-2 text-slate-200 font-medium">
                <input
                  type="checkbox"
                  checked={!!smtpProxy.enabled}
                  onChange={(e) => updateSMTPProxy({ enabled: e.target.checked })}
                />
                {t('settings.smtpProxyEnable')}
              </label>
              <p className="text-[11px] text-slate-400">
                {t('settings.smtpProxyDesc')}
              </p>
              <input
                value={smtpProxy.address || ''}
                onChange={(e) => updateSMTPProxy({ address: e.target.value })}
                placeholder={t('settings.telegramProxyAddressPlaceholder')}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
              />
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                <div>
                  <label className="text-slate-400 block mb-1">{t('settings.proxyUsernameOptional')}</label>
                  <input
                    value={smtpProxy.username || ''}
                    onChange={(e) => updateSMTPProxy({ username: e.target.value })}
                    placeholder={t('settings.proxyUsernameOptional')}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                  />
                </div>
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-slate-400">{t('settings.proxyPasswordOptional')}</label>
                    {smtpProxy.has_password && (
                      <button
                        type="button"
                        onClick={() => {
                          setClearSmtpProxyPassword(!clearSmtpProxyPassword);
                          if (!clearSmtpProxyPassword) setSmtpProxyPassword('');
                        }}
                        className={`text-[11px] transition ${
                          clearSmtpProxyPassword
                            ? 'text-amber-300'
                            : 'text-slate-400 hover:text-rose-300'
                        }`}
                      >
                        {clearSmtpProxyPassword
                          ? t('settings.cancelClearProxyPassword')
                          : t('settings.clearProxyPassword')}
                      </button>
                    )}
                  </div>
                  <input
                    type="password"
                    value={smtpProxyPassword}
                    onChange={(e) => {
                      setSmtpProxyPassword(e.target.value);
                      if (clearSmtpProxyPassword) setClearSmtpProxyPassword(false);
                    }}
                    disabled={clearSmtpProxyPassword}
                    autoComplete="new-password"
                    placeholder={
                      clearSmtpProxyPassword
                        ? t('settings.clearOnSave')
                        : smtpProxy.has_password
                          ? t('settings.savedKeep')
                          : t('settings.proxyPasswordOptional')
                    }
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                  />
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                disabled={testingSMTP}
                onClick={handleTestSMTP}
                className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 transition disabled:opacity-60"
              >
                {testingSMTP ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                ) : (
                  <Mail className="w-3.5 h-3.5 text-emerald-400" />
                )}
                {testingSMTP ? t('settings.smtpTesting') : t('settings.smtpTest')}
              </button>
            </div>

            {smtpTestResult && (
              <div
                className={`rounded-lg border p-3 text-xs flex items-center gap-2 ${
                  smtpTestResult.ok
                    ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                    : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
                }`}
              >
                {smtpTestResult.ok ? (
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                ) : (
                  <XCircle className="w-4 h-4 text-rose-400 shrink-0" />
                )}
                <span>{smtpTestResult.ok ? smtpTestResult.message : smtpTestResult.error}</span>
              </div>
            )}
          </section>

          {/* Webhook push */}
          <section className="rounded-xl border border-slate-800 bg-slate-950/40 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-2.5 border-b border-slate-800/80">
              <h4 className="text-xs font-semibold text-white flex items-center gap-2">
                <Webhook className="w-4 h-4 text-indigo-400" />
                {t('settings.webhookSectionTitle')}
              </h4>
              <label className="inline-flex items-center gap-2 text-xs text-slate-200 font-medium shrink-0">
                <input
                  type="checkbox"
                  checked={!!webhookCfg.enabled}
                  onChange={(e) =>
                    setSettings({
                      ...settings,
                      notifications: {
                        ...settings.notifications,
                        webhook: { ...webhookCfg, enabled: e.target.checked },
                      },
                    })
                  }
                />
                {t('settings.enableWebhook')}
              </label>
            </div>

            <div>
              <label className="text-slate-400 block mb-1" htmlFor="webhook-url-input">
                {t('settings.webhookUrl')}
              </label>
              <input
                id="webhook-url-input"
                value={webhookCfg.url || ''}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    notifications: {
                      ...settings.notifications,
                      webhook: { ...webhookCfg, url: e.target.value },
                    },
                  })
                }
                placeholder="https://example.com/webhook"
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
              />
            </div>

            <SecretTokenInput
              id="webhook-secret-input"
              label={t('settings.webhookSecret')}
              value={webhookCfg.secret || ''}
              placeholder={t('settings.webhookSecret')}
              generateLabel={t('settings.tokenGenerate')}
              copyLabel={t('settings.tokenCopy')}
              copiedLabel={t('settings.tokenCopied')}
              onChange={(nextVal) =>
                setSettings({
                  ...settings,
                  notifications: {
                    ...settings.notifications,
                    webhook: { ...webhookCfg, secret: nextVal },
                  },
                })
              }
            />

            {webhookUnsaved && (
              <p className="text-[11px] text-amber-300">{t('settings.webhookUnsavedHint')}</p>
            )}
          </section>

          {/* RSS subscription */}
          <section className="rounded-xl border border-slate-800 bg-slate-950/40 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 pb-2.5 border-b border-slate-800/80">
              <h4 className="text-xs font-semibold text-white flex items-center gap-2">
                <Rss className="w-4 h-4 text-amber-400" />
                {t('settings.rssSectionTitle')}
              </h4>
              <label className="inline-flex items-center gap-2 text-xs text-slate-200 font-medium shrink-0">
                <input
                  type="checkbox"
                  checked={!!rssCfg.enabled}
                  onChange={(e) => {
                    const enabled = e.target.checked;
                    const patch: Record<string, any> = { enabled };
                    if (enabled && !String(rssCfg.token || '').trim()) {
                      try {
                        patch.token = generateRandomRSSToken();
                      } catch {
                        // Leave blank if browser crypto API is unavailable
                      }
                    }
                    if (rssErr) setRssErr('');
                    updateRSS(patch);
                  }}
                />
                {t('settings.enableRSS')}
              </label>
            </div>

            <SecretTokenInput
              id="rss-token-input"
              label={t('settings.rssToken')}
              value={rssCfg.token || ''}
              placeholder={t('settings.rssTokenPlaceholder')}
              generateLabel={t('settings.tokenGenerate')}
              copyLabel={t('settings.tokenCopy')}
              copiedLabel={t('settings.tokenCopied')}
              error={rssErr}
              onFocusChange={setRssTokenFocused}
              onChange={(nextVal) => {
                updateRSS({ token: nextVal });
                if (rssErr) setRssErr('');
              }}
            />

            <div className="rounded-lg border border-slate-800/80 bg-slate-900/50 p-3 space-y-2">
              <div className="text-slate-400">{t('settings.rssItemsLabel')}</div>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                <label className="flex items-center gap-1.5 text-slate-200">
                  <input
                    type="checkbox"
                    checked={!!rssCfg.sms}
                    onChange={(e) => updateRSS({ sms: e.target.checked })}
                  />
                  {t('settings.rssSMS')}
                </label>
                <label className="flex items-center gap-1.5 text-slate-200">
                  <input
                    type="checkbox"
                    checked={!!rssCfg.calls}
                    onChange={(e) => updateRSS({ calls: e.target.checked })}
                  />
                  {t('settings.rssCalls')}
                </label>
                <label className="flex items-center gap-1.5 text-slate-200">
                  <input
                    type="checkbox"
                    checked={!!rssCfg.status}
                    onChange={(e) => updateRSS({ status: e.target.checked })}
                  />
                  {t('settings.rssStatus')}
                </label>
              </div>
              <p className="text-[11px] text-slate-500">{t('settings.rssStatusHint')}</p>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center gap-2">
                <input
                  readOnly
                  value={rssDisplayURL}
                  placeholder={`${window.location.origin}/api/rss?token=...`}
                  className="flex-1 min-w-0 rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-[11px] text-slate-300"
                />
                <button
                  type="button"
                  disabled={!rssURL}
                  onClick={handleCopyRSSLink}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 transition disabled:opacity-40 disabled:pointer-events-none shrink-0"
                >
                  {rssCopied ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                  {rssCopied ? t('settings.rssCopied') : t('settings.rssCopyLink')}
                </button>
              </div>
              {rssUnsaved && (
                <p className="text-[11px] text-amber-300">{t('settings.rssUnsavedHint')}</p>
              )}
            </div>
          </section>
        </div>
      </div>

      {/* Standalone SMS API module */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2">
          <h3 className="text-sm font-semibold text-white flex items-center gap-2">
            <Send className="w-4 h-4 text-sky-400" />
            {t('settings.smsAPITitle')}
          </h3>
          <label className="inline-flex items-center gap-2 text-xs text-slate-200 font-medium shrink-0">
            <input
              type="checkbox"
              checked={!!smsAPICfg.enabled}
              onChange={(e) => {
                const enabled = e.target.checked;
                const patch: Record<string, any> = { enabled };
                if (enabled && !String(smsAPICfg.token || '').trim()) {
                  try {
                    patch.token = generateRandomRSSToken();
                  } catch {
                    // Leave blank if browser crypto API is unavailable
                  }
                }
                if (smsAPIErr) setSmsAPIErr('');
                updateSMSAPI(patch);
              }}
            />
            {t('settings.enableSMSAPI')}
          </label>
        </div>

        <div className="space-y-3 text-xs">
          <SecretTokenInput
            id="sms-api-token-input"
            label={t('settings.smsAPIToken')}
            value={smsAPICfg.token || ''}
            placeholder={t('settings.smsAPITokenPlaceholder')}
            generateLabel={t('settings.tokenGenerate')}
            copyLabel={t('settings.tokenCopy')}
            copiedLabel={t('settings.tokenCopied')}
            error={smsAPIErr}
            onChange={(nextVal) => {
              updateSMSAPI({ token: nextVal });
              if (smsAPIErr) setSmsAPIErr('');
            }}
          />

          <p className="text-[11px] text-slate-500 font-mono break-all">
            {t('settings.smsAPIHint', { origin: window.location.origin })}
          </p>
          {smsAPIUnsaved && (
            <p className="text-[11px] text-amber-300">{t('settings.smsAPIUnsavedHint')}</p>
          )}
        </div>
      </div>

      <div className="flex items-center gap-3">
        <button
          type="submit"
          className="inline-flex items-center gap-1.5 px-5 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-xs font-semibold text-white transition"
        >
          <Save className="w-4 h-4" /> {t('settings.save')}
        </button>
        {savedMsg && <span className="text-xs text-emerald-400">{savedMsg}</span>}
      </div>
      </form>

      <CredentialsModal
        open={credentialsOpen}
        onClose={() => setCredentialsOpen(false)}
        onSuccess={(message) => {
          setCredentialMsg(message);
          setSavedMsg('');
        }}
      />
    </>
  );
};
