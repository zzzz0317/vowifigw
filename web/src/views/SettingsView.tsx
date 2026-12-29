import React, { useEffect, useState } from 'react';
import { Check, CheckCircle2, Copy, Globe, KeyRound, Loader2, RefreshCw, Rss, Save, Send, Settings as SettingsIcon, XCircle } from 'lucide-react';
import { apiFetch, useGatewayStore } from '../store/useGatewayStore';
import type { ProxyTestResult, SOCKS5Config } from '../types';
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

const normalizeSettingsPayload = (next: any) => {
  next.epdg = next.epdg || {};
  next.epdg.socks5 = { ...DEFAULT_SOCKS5, ...(next.epdg.socks5 || {}) };
  next.notifications = next.notifications || {};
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
  next.notifications.telegram.proxy = {
    ...DEFAULT_SOCKS5,
    ...(next.notifications.telegram.proxy || {}),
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
  const [webhookSecret, setWebhookSecret] = useState('');
  const [clearWebhookSecret, setClearWebhookSecret] = useState(false);
  const [botToken, setBotToken] = useState('');
  const [clearBotToken, setClearBotToken] = useState(false);
  const [telegramProxyPassword, setTelegramProxyPassword] = useState('');
  const [clearTelegramProxyPassword, setClearTelegramProxyPassword] = useState(false);
  const [repeatIntervalInput, setRepeatIntervalInput] = useState('1800');
  const [telegramAlertErr, setTelegramAlertErr] = useState('');
  const [savedRSS, setSavedRSS] = useState<{ enabled: boolean; token: string }>({ enabled: false, token: '' });
  const [rssErr, setRssErr] = useState('');
  const [rssCopied, setRssCopied] = useState(false);
  const [savedSMSAPI, setSavedSMSAPI] = useState<{ enabled: boolean; token: string }>({ enabled: false, token: '' });
  const [smsAPIErr, setSmsAPIErr] = useState('');
  const [smsAPICopied, setSmsAPICopied] = useState(false);
  const [testingProxy, setTestingProxy] = useState(false);
  const [proxyTestResult, setProxyTestResult] = useState<ProxyTestResult | null>(null);

  useEffect(() => {
    apiFetch('/api/settings').then((d) => {
      const next = normalizeSettingsPayload(d.settings || {});
      setSettings(next);
      setRepeatIntervalInput(String(next.notifications.telegram.alert_repeat_interval_sec));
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
            ...settings.notifications.webhook,
            secret: webhookSecret,
            clear_secret: clearWebhookSecret,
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
            clear_proxy_password: clearTelegramProxyPassword,
            proxy: { ...tgProxy, password: telegramProxyPassword },
          },
        },
        logging: settings.logging,
      }),
    });
    const next = normalizeSettingsPayload(d.settings || {});
    setSettings(next);
    setRepeatIntervalInput(String(next.notifications.telegram.alert_repeat_interval_sec));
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
    setWebhookSecret('');
    setClearWebhookSecret(false);
    setBotToken('');
    setClearBotToken(false);
    setTelegramProxyPassword('');
    setClearTelegramProxyPassword(false);
    useGatewayStore
      .getState()
      .setDefaultUserAgent(next.sip?.default_user_agent || DEFAULT_SIP_USER_AGENT);
    useGatewayStore.getState().setGlobalSocks5(next.epdg.socks5);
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
        <h3 className="text-sm font-semibold text-white">{t('settings.notifyTitle')}</h3>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div className="space-y-2">
            <label className="flex items-center gap-2 text-slate-200 font-medium">
              <input
                type="checkbox"
                checked={!!settings.notifications.webhook.enabled}
                onChange={(e) =>
                  setSettings({
                    ...settings,
                    notifications: {
                      ...settings.notifications,
                      webhook: { ...settings.notifications.webhook, enabled: e.target.checked },
                    },
                  })
                }
              />
              {t('settings.enableWebhook')}
            </label>
            <input
              value={settings.notifications.webhook.url || ''}
              onChange={(e) =>
                setSettings({
                  ...settings,
                  notifications: {
                    ...settings.notifications,
                    webhook: { ...settings.notifications.webhook, url: e.target.value },
                  },
                })
              }
              placeholder="https://example.com/webhook"
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
            />
            <div className="flex items-center justify-between mb-1">
              <label className="text-slate-400">{t('settings.webhookSecret')}</label>
              {settings.notifications.webhook.has_secret && (
                <button
                  type="button"
                  onClick={() => {
                    setClearWebhookSecret(!clearWebhookSecret);
                    if (!clearWebhookSecret) setWebhookSecret('');
                  }}
                  className={`text-[11px] transition ${
                    clearWebhookSecret ? 'text-amber-300' : 'text-slate-400 hover:text-rose-300'
                  }`}
                >
                  {clearWebhookSecret ? t('settings.cancelClearSecret') : t('settings.clearSecret')}
                </button>
              )}
            </div>
            <input
              type="password"
              value={webhookSecret}
              onChange={(e) => {
                setWebhookSecret(e.target.value);
                if (clearWebhookSecret) setClearWebhookSecret(false);
              }}
              disabled={clearWebhookSecret}
              autoComplete="new-password"
              placeholder={
                clearWebhookSecret
                  ? t('settings.secretClearOnSave')
                  : settings.notifications.webhook.has_secret
                    ? t('settings.savedKeep')
                    : t('settings.webhookSecret')
              }
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
            />

            {(() => {
              const smsAPICfg = settings.notifications.sms_api || {
                enabled: false,
                token: '',
              };
              const trimmedToken = String(smsAPICfg.token || '').trim();
              const smsAPIUnsaved =
                !!smsAPICfg.enabled !== savedSMSAPI.enabled || trimmedToken !== savedSMSAPI.token;

              const updateSMSAPI = (patch: Record<string, any>) => {
                setSettings({
                  ...settings,
                  notifications: {
                    ...settings.notifications,
                    sms_api: { ...smsAPICfg, ...patch },
                  },
                });
              };

              const handleCopySMSAPIToken = async () => {
                if (!trimmedToken) return;
                let ok = false;
                try {
                  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                    await navigator.clipboard.writeText(trimmedToken);
                    ok = true;
                  }
                } catch {
                  ok = false;
                }
                if (!ok) {
                  try {
                    const ta = document.createElement('textarea');
                    ta.value = trimmedToken;
                    ta.style.position = 'fixed';
                    ta.style.opacity = '0';
                    document.body.appendChild(ta);
                    ta.select();
                    ok = document.execCommand('copy');
                    document.body.removeChild(ta);
                  } catch {
                    ok = false;
                  }
                }
                if (ok) {
                  setSmsAPICopied(true);
                  window.setTimeout(() => setSmsAPICopied(false), 2000);
                }
              };

              return (
                <div className="pt-4 mt-4 border-t border-slate-800 space-y-3">
                  <label className="flex items-center gap-2 text-slate-200 font-medium">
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
                    <Send className="w-3.5 h-3.5 text-sky-400" />
                    {t('settings.enableSMSAPI')}
                  </label>

                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label className="text-slate-400" htmlFor="sms-api-token-input">
                        {t('settings.smsAPIToken')}
                      </label>
                      <div className="flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => {
                            try {
                              updateSMSAPI({ token: generateRandomRSSToken() });
                              if (smsAPIErr) setSmsAPIErr('');
                            } catch {
                              // Ignore if browser crypto API is unavailable
                            }
                          }}
                          className="inline-flex items-center gap-1 text-[11px] text-indigo-400 hover:text-indigo-300 transition"
                        >
                          <RefreshCw className="w-3 h-3" />
                          {t('settings.smsAPIGenerateToken')}
                        </button>
                        <button
                          type="button"
                          disabled={!trimmedToken}
                          onClick={handleCopySMSAPIToken}
                          className="inline-flex items-center gap-1 text-[11px] text-slate-300 hover:text-white transition disabled:opacity-50"
                        >
                          {smsAPICopied ? (
                            <Check className="w-3 h-3 text-emerald-400" />
                          ) : (
                            <Copy className="w-3 h-3" />
                          )}
                          {smsAPICopied ? t('settings.smsAPICopied') : t('settings.smsAPICopyToken')}
                        </button>
                      </div>
                    </div>
                    <input
                      id="sms-api-token-input"
                      value={smsAPICfg.token || ''}
                      onChange={(e) => {
                        updateSMSAPI({ token: e.target.value });
                        if (smsAPIErr) setSmsAPIErr('');
                      }}
                      placeholder={t('settings.smsAPITokenPlaceholder')}
                      className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                    />
                    {smsAPIErr && <p className="text-[11px] text-rose-400 mt-1">{smsAPIErr}</p>}
                  </div>

                  <p className="text-[11px] text-slate-500 font-mono break-all">
                    {t('settings.smsAPIHint', { origin: window.location.origin })}
                  </p>
                  {smsAPIUnsaved && (
                    <p className="text-[11px] text-amber-300">{t('settings.smsAPIUnsavedHint')}</p>
                  )}
                </div>
              );
            })()}

            {(() => {
              const rssCfg = settings.notifications.rss || {
                enabled: false,
                token: '',
                sms: true,
                calls: true,
                status: true,
              };
              const trimmedToken = String(rssCfg.token || '').trim();
              const rssURL = trimmedToken
                ? `${window.location.origin}/api/rss?token=${encodeURIComponent(trimmedToken)}`
                : '';
              const rssUnsaved =
                !!rssCfg.enabled !== savedRSS.enabled || trimmedToken !== savedRSS.token;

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
                let ok = false;
                try {
                  if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                    await navigator.clipboard.writeText(rssURL);
                    ok = true;
                  }
                } catch {
                  ok = false;
                }
                if (!ok) {
                  try {
                    const ta = document.createElement('textarea');
                    ta.value = rssURL;
                    ta.style.position = 'fixed';
                    ta.style.opacity = '0';
                    document.body.appendChild(ta);
                    ta.select();
                    ok = document.execCommand('copy');
                    document.body.removeChild(ta);
                  } catch {
                    ok = false;
                  }
                }
                if (ok) {
                  setRssCopied(true);
                  window.setTimeout(() => setRssCopied(false), 2000);
                }
              };

              return (
                <div className="pt-4 mt-4 border-t border-slate-800 space-y-3">
                  <label className="flex items-center gap-2 text-slate-200 font-medium">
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
                    <Rss className="w-3.5 h-3.5 text-amber-400" />
                    {t('settings.enableRSS')}
                  </label>

                  <div>
                    <div className="flex items-center justify-between mb-1">
                      <label className="text-slate-400" htmlFor="rss-token-input">
                        {t('settings.rssToken')}
                      </label>
                      <button
                        type="button"
                        onClick={() => {
                          try {
                            updateRSS({ token: generateRandomRSSToken() });
                            if (rssErr) setRssErr('');
                          } catch {
                            // Ignore if browser crypto API is unavailable
                          }
                        }}
                        className="inline-flex items-center gap-1 text-[11px] text-indigo-400 hover:text-indigo-300 transition"
                      >
                        <RefreshCw className="w-3 h-3" />
                        {t('settings.rssGenerateToken')}
                      </button>
                    </div>
                    <input
                      id="rss-token-input"
                      value={rssCfg.token || ''}
                      onChange={(e) => {
                        updateRSS({ token: e.target.value });
                        if (rssErr) setRssErr('');
                      }}
                      placeholder={t('settings.rssTokenPlaceholder')}
                      className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                    />
                    {rssErr && <p className="text-[11px] text-rose-400 mt-1">{rssErr}</p>}
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 space-y-2">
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
                        value={rssURL}
                        placeholder={`${window.location.origin}/api/rss?token=...`}
                        className="flex-1 min-w-0 rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-[11px] text-slate-300"
                      />
                      <button
                        type="button"
                        disabled={!rssURL}
                        onClick={handleCopyRSSLink}
                        className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 transition disabled:opacity-50 shrink-0"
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
                </div>
              );
            })()}
          </div>

          <div className="space-y-2">
            <label className="flex items-center gap-2 text-slate-200 font-medium">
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
            <input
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
            <p className="text-[11px] text-slate-400">
              {t('settings.telegramApiDesc')}
            </p>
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
            <input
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
            <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 space-y-2">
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
            </div>
            <div className="rounded-lg border border-slate-800 bg-slate-950/50 p-3 space-y-2">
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
          </div>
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
