import React, { useState } from 'react';
import {
  Bell,
  Bot,
  Cpu,
  Globe,
  Loader2,
  Mail,
  PlusCircle,
  Power,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Usb,
  Wifi,
  AlertTriangle,
  CheckCircle2,
  Lock,
  XCircle,
} from 'lucide-react';
import { apiFetch, useGatewayStore } from '../store/useGatewayStore';
import type {
  LineConfig,
  LineSMTPConfig,
  LineTelegramConfig,
  NotifyTargetMode,
  ProxyMode,
  ProxyTestResult,
  SIMIdentity,
  SOCKS5Config,
} from '../types';
import {
  DEFAULT_SIP_USER_AGENT,
  DEVICE_PROFILE_PRESETS,
  generateRandomDeviceProfile,
} from '../utils/deviceProfile';
import { generateRandomSIPPassword } from '../utils/secureRandom';
import { useT } from '../i18n/useT';

const PHASE_BADGE: Record<string, { labelKey: string; cls: string }> = {
  OK: { labelKey: 'overview.phase.OK', cls: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30' },
  REGISTERING: { labelKey: 'overview.phase.REGISTERING', cls: 'bg-sky-500/15 text-sky-400 border-sky-500/30' },
  TUNNEL_UP: { labelKey: 'overview.phase.TUNNEL_UP', cls: 'bg-teal-500/15 text-teal-400 border-teal-500/30' },
  TUNNEL_SETUP: { labelKey: 'overview.phase.TUNNEL_SETUP', cls: 'bg-amber-500/15 text-amber-300 border-amber-500/30' },
  EPDG_UNRESOLVED: { labelKey: 'overview.phase.EPDG_UNRESOLVED', cls: 'bg-orange-500/15 text-orange-400 border-orange-500/30' },
  PIN_PROBLEM: { labelKey: 'overview.phase.PIN_PROBLEM', cls: 'bg-rose-500/15 text-rose-400 border-rose-500/30' },
  NO_CARD: { labelKey: 'overview.phase.NO_CARD', cls: 'bg-slate-500/15 text-slate-400 border-slate-600/40' },
  STOPPED: { labelKey: 'overview.phase.STOPPED', cls: 'bg-slate-700/30 text-slate-400 border-slate-700' },
  ERROR: { labelKey: 'overview.phase.ERROR', cls: 'bg-rose-500/20 text-rose-300 border-rose-500/40' },
};

const MASKED_SECRET = '****************';

const DEFAULT_LINE_SOCKS5: SOCKS5Config = {
  enabled: false,
  address: '',
  username: '',
  has_password: false,
  remote_dns: '',
  ip_family: 'prefer_ipv4',
};

const DEFAULT_LINE_TELEGRAM: LineTelegramConfig = {
  push_mode: 'global',
  alert_mode: 'global',
  has_token: false,
  chat_id: '',
};

const DEFAULT_LINE_SMTP: LineSMTPConfig = {
  push_mode: 'global',
  alert_mode: 'global',
  to: '',
};

function computeEPDGFQDN(ed: Partial<LineConfig>): string {
  const override = (ed.epdg_override || '').trim();
  if (override) return override;
  const mcc = (ed.mcc || '').replace(/\D/g, '');
  const mnc = (ed.mnc || '').replace(/\D/g, '');
  if (!mcc || !mnc) return '';
  return `epdg.epc.mnc${mnc.padStart(3, '0')}.mcc${mcc.padStart(3, '0')}.pub.3gppnetwork.org`;
}

export const Overview: React.FC = () => {
  const t = useT();
  const { cards, lines, defaultUserAgent, globalSocks5, globalTelegram, globalSMTP, refreshAll } = useGatewayStore();
  const [scanning, setScanning] = useState(false);
  const [editing, setEditing] = useState<Partial<LineConfig> & { pin?: string; reader_id?: string } | null>(null);
  const [saving, setSaving] = useState(false);
  const [errMsg, setErrMsg] = useState('');
  const [socks5Password, setSocks5Password] = useState('');
  const [clearSocks5Password, setClearSocks5Password] = useState(false);
  const [lineBotToken, setLineBotToken] = useState('');
  const [clearLineBotToken, setClearLineBotToken] = useState(false);
  const [testingProxy, setTestingProxy] = useState(false);
  const [proxyTestResult, setProxyTestResult] = useState<ProxyTestResult | null>(null);
  const [sipPassFocused, setSipPassFocused] = useState(false);

  const resetProxyModalState = () => {
    setSocks5Password('');
    setClearSocks5Password(false);
    setLineBotToken('');
    setClearLineBotToken(false);
    setTestingProxy(false);
    setProxyTestResult(null);
    setSipPassFocused(false);
  };

  const formatLineProxyLabel = (line: LineConfig): string => {
    const tun = line.status?.tunnel;
    if (tun?.proxy_mode === 'socks5' && tun.proxy_addr) {
      return `SOCKS5 · ${tun.proxy_addr}`;
    }
    if (tun?.proxy_mode === 'direct') {
      return t('overview.proxy.direct');
    }
    if (line.proxy_mode === 'direct') {
      return t('overview.proxy.directForced');
    }
    if (line.proxy_mode === 'custom' && line.socks5?.address) {
      return `SOCKS5 · ${line.socks5.address}`;
    }
    if (globalSocks5?.enabled && globalSocks5.address) {
      return `SOCKS5 · ${globalSocks5.address}${t('overview.proxy.globalSuffix')}`;
    }
    return t('overview.proxy.directGlobal');
  };

  const handleScan = async () => {
    setScanning(true);
    try {
      await apiFetch('/api/readers/scan', { method: 'POST' });
      await refreshAll();
    } finally {
      setScanning(false);
    }
  };

  const openProvisionModal = (card: SIMIdentity) => {
    resetProxyModalState();
    const existing = lines.find((l) => card.iccid && l.iccid === card.iccid);
    const hasSimIdentity = Boolean(
      card.present && ((card.iccid?.trim() && card.imsi?.trim()) || card.pin_enabled),
    );
    if (!card.present || (!existing && !hasSimIdentity)) {
      return;
    }
    if (existing) {
      setErrMsg('');
      setEditing({
        ...existing,
        proxy_mode: existing.proxy_mode || 'inherit',
        socks5: { ...DEFAULT_LINE_SOCKS5, ...(existing.socks5 || {}) },
        notifications: {
          ...(existing.notifications || {}),
          telegram: { ...DEFAULT_LINE_TELEGRAM, ...(existing.notifications?.telegram || {}) },
          smtp: { ...DEFAULT_LINE_SMTP, ...(existing.notifications?.smtp || {}) },
        },
        pin: '',
      });
      return;
    }
    const dev = generateRandomDeviceProfile();
    setEditing({
      id: '',
      name: card.mcc && card.mnc ? `SIM ${card.mcc}-${card.mnc}` : 'New VoWiFi SIM',
      enabled: true,
      iccid: card.iccid || '',
      imsi: card.imsi || '',
      mcc: card.mcc || '',
      mnc: card.mnc || '',
      usb_port_path: card.usb_port_path || '',
      reader_name: card.reader_name || '',
      reader_id: card.reader_id,
      smsc: card.smsc || '',
      imei: dev.imei,
      imeisv: '',
      user_agent: dev.user_agent,
      proxy_mode: 'inherit',
      socks5: { ...DEFAULT_LINE_SOCKS5 },
      notifications: {
        telegram: { ...DEFAULT_LINE_TELEGRAM },
        smtp: { ...DEFAULT_LINE_SMTP },
      },
      apn: 'ims',
      idr_mode: 'apn',
      cp_mode: 'auto',
      use_reauth_id: true,
      dedicated_port: 0,
      sip_accounts: [
        {
          username: card.imsi || `sim${lines.length + 1}`,
          password: generateRandomSIPPassword(),
        },
      ],
      pin: '',
    });
    setErrMsg('');
  };

  const handleSaveLine = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!editing) return;
    setSaving(true);
    setErrMsg('');
    try {
      let current = { ...editing };
      const readerCard = current.reader_id ? cards.find((c) => c.reader_id === current.reader_id) : undefined;
      if ((!current.imsi?.trim() || !current.iccid?.trim()) && readerCard?.pin_enabled && !current.pin) {
        setErrMsg(t('overview.err.pinRequired'));
        setSaving(false);
        return;
      }
      if ((!current.imsi?.trim() || !current.iccid?.trim()) && current.reader_id && current.pin) {
        const res = await apiFetch<{ ok: boolean; card: SIMIdentity }>('/api/readers/verify-pin', {
          method: 'POST',
          body: JSON.stringify({ reader_id: current.reader_id, pin: current.pin }),
        });
        current.imsi = current.imsi?.trim() || res.card.imsi || '';
        current.iccid = current.iccid?.trim() || res.card.iccid || '';
        current.mcc = res.card.mcc || current.mcc;
        current.mnc = res.card.mnc || current.mnc;
        current.smsc = current.smsc || res.card.smsc;
        if ((!current.name || current.name === 'New VoWiFi SIM') && res.card.mcc && res.card.mnc) {
          current.name = `SIM ${res.card.mcc}-${res.card.mnc}`;
        }
        if (
          res.card.imsi &&
          current.sip_accounts?.length === 1 &&
          /^sim\d+$/.test(current.sip_accounts[0].username)
        ) {
          current.sip_accounts = [{ ...current.sip_accounts[0], username: res.card.imsi }];
        }
      }
      if (!current.iccid?.trim() || !current.imsi?.trim()) {
        setErrMsg(t('overview.err.simIdentityRequired'));
        setSaving(false);
        return;
      }
      const existingSIPAccounts = current.id
        ? lines.find((line) => line.id === current.id)?.sip_accounts || []
        : [];
      const missingSIPPassword = current.sip_accounts?.some((acct) => {
        if (!acct.username?.trim()) return true;
        if (acct.password?.trim()) return false;
        return !existingSIPAccounts.some(
          (existing) => existing.username === acct.username && existing.has_password,
        );
      });
      if (missingSIPPassword) {
        setErrMsg(t('overview.err.sipCredentials'));
        setSaving(false);
        return;
      }
      const shouldAutoStart = !current.id || current.enabled !== false;
      const lineTg = { ...DEFAULT_LINE_TELEGRAM, ...(current.notifications?.telegram || {}) };
      const lineSMTP = { ...DEFAULT_LINE_SMTP, ...(current.notifications?.smtp || {}) };
      await apiFetch('/api/lines', {
        method: 'POST',
        body: JSON.stringify({
          ...current,
          enabled: shouldAutoStart,
          auto_start: shouldAutoStart,
          socks5_password: socks5Password,
          clear_socks5_password: clearSocks5Password,
          notifications: {
            ...(current.notifications || {}),
            telegram: {
              push_mode: lineTg.push_mode || 'global',
              alert_mode: lineTg.alert_mode || 'global',
              chat_id: (lineTg.chat_id || '').trim(),
              bot_token: clearLineBotToken ? '' : lineBotToken.trim(),
              clear_token: clearLineBotToken,
            },
            smtp: {
              push_mode: lineSMTP.push_mode || 'global',
              alert_mode: lineSMTP.alert_mode || 'global',
              to: (lineSMTP.to || '').trim(),
            },
          },
        }),
      });
      setEditing(null);
      resetProxyModalState();
      await refreshAll();
    } catch (err: any) {
      setErrMsg(err.message || t('overview.err.saveFailed'));
    } finally {
      setSaving(false);
    }
  };

  const handleTestLineProxy = async () => {
    if (!editing) return;
    const mode: ProxyMode = editing.proxy_mode || 'inherit';
    const isInherit = mode === 'inherit';
    const s5: SOCKS5Config = isInherit
      ? { ...DEFAULT_LINE_SOCKS5, ...globalSocks5 }
      : { ...DEFAULT_LINE_SOCKS5, ...(editing.socks5 || {}) };
    const targetHost = computeEPDGFQDN(editing);
    setTestingProxy(true);
    setProxyTestResult(null);
    try {
      const res = await apiFetch<ProxyTestResult>('/api/proxy/test', {
        method: 'POST',
        body: JSON.stringify({
          scope: isInherit ? 'global' : 'line',
          line_id: isInherit ? '' : editing.id || '',
          address: s5.address || '',
          username: s5.username || '',
          password: isInherit ? '' : socks5Password,
          clear_password: isInherit ? false : clearSocks5Password,
          remote_dns: s5.remote_dns || '',
          ip_family: s5.ip_family || 'prefer_ipv4',
          target_host: targetHost,
        }),
      });
      setProxyTestResult(res);
    } catch (err: any) {
      setProxyTestResult({
        ok: false,
        address: s5.address || '',
        target_host: targetHost,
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

  const toggleLine = async (line: LineConfig, start: boolean) => {
    await apiFetch(`/api/lines/${line.id}/${start ? 'start' : 'stop'}`, { method: 'POST' });
    await refreshAll();
  };

  const deleteLine = async (line: LineConfig) => {
    if (!confirm(t('overview.confirmDelete', { name: line.name, imsi: line.imsi }))) return;
    await apiFetch(`/api/lines/${line.id}`, { method: 'DELETE' });
    await refreshAll();
  };

  return (
    <div className="space-y-8">
      {/* Section 1: Physical USB Smartcard Readers */}
      <section className="space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold text-white flex items-center gap-2">
              <Usb className="w-5 h-5 text-indigo-400" />
              {t('overview.readers.title')}
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {t('overview.readers.desc')}
            </p>
          </div>
          <button
            onClick={handleScan}
            disabled={scanning}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${scanning ? 'animate-spin' : ''}`} />
            {t('overview.scan')}
          </button>
        </div>

        {cards.length === 0 ? (
          <div className="rounded-xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center text-slate-400 text-sm">
            {t('overview.noReaders')}
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-4">
            {cards.map((card) => {
              const bound = lines.find((l) => card.iccid && l.iccid === card.iccid);
              const hasSimIdentity = Boolean(
                card.present && ((card.iccid?.trim() && card.imsi?.trim()) || card.pin_enabled),
              );
              const hasCardChip = Boolean(
                card.present && (hasSimIdentity || card.atr_hex || card.iccid?.trim() || card.imsi?.trim()),
              );
              const canOpenModal = Boolean(card.present && (bound || hasSimIdentity));
              return (
                <div
                  key={card.reader_id}
                  className="rounded-xl border border-slate-800 bg-slate-900/70 p-4 flex flex-col justify-between gap-4 hover:border-slate-700 transition"
                >
                  <div className="space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="text-sm font-medium text-slate-100">{card.reader_name}</div>
                        <div className="text-[11px] text-slate-400 font-mono mt-0.5">
                          {t('overview.topology', { path: card.usb_port_path || 'N/A', backend: card.backend.toUpperCase() })}
                        </div>
                      </div>
                      <span
                        className={`px-2 py-0.5 text-[11px] rounded-full border ${
                          hasSimIdentity
                            ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                            : hasCardChip
                              ? 'bg-amber-500/10 text-amber-300 border-amber-500/30'
                              : 'bg-slate-800 text-slate-400 border-slate-700'
                        }`}
                      >
                        {hasSimIdentity
                          ? t('overview.present')
                          : hasCardChip
                            ? t('overview.noValidSim')
                            : t('overview.emptySlot')}
                      </span>
                    </div>

                    {hasCardChip && (
                      <div className="grid grid-cols-2 gap-2 pt-2 border-t border-slate-800/80 text-xs">
                        <div>
                          <span className="text-slate-500">ICCID:</span>
                          <div className="font-mono text-slate-200 truncate" title={card.iccid}>
                            {card.iccid || '—'}
                          </div>
                        </div>
                        <div>
                          <span className="text-slate-500">IMSI:</span>
                          <div className="font-mono text-slate-200 truncate">
                            {card.imsi || (card.pin_enabled ? t('overview.pinRequired') : '—')}
                          </div>
                        </div>
                        <div>
                          <span className="text-slate-500">{t('overview.plmn')}</span>
                          <div className="font-mono text-slate-300 truncate">
                            {card.mcc ? `${card.mcc}-${card.mnc}` : '—'} {card.smsc ? `· ${card.smsc}` : ''}
                          </div>
                        </div>
                        <div>
                          <span className="text-slate-500">{t('overview.pinStatus')}</span>
                          <div className="text-slate-300 flex items-center gap-1">
                            {card.pin_enabled ? (
                              <>
                                <Lock className="w-3 h-3 text-amber-400" />{' '}
                                {t('overview.pinEnabled', { tries: card.pin_tries ?? '?' })}
                              </>
                            ) : (
                              t('overview.pinDisabled')
                            )}
                          </div>
                        </div>
                      </div>
                    )}
                  </div>

                  {hasCardChip && (
                    <div className="flex items-center justify-between pt-2 border-t border-slate-800/80">
                      {bound ? (
                        <span className="text-xs text-indigo-400 flex items-center gap-1">
                          <CheckCircle2 className="w-3.5 h-3.5" />{' '}
                          {t('overview.bound', { id: bound.id, name: bound.name })}
                        </span>
                      ) : !hasSimIdentity ? (
                        <span className="text-xs text-slate-400">{t('overview.unusableSim')}</span>
                      ) : (
                        <span className="text-xs text-amber-300">{t('overview.unprovisioned')}</span>
                      )}
                      <button
                        onClick={() => openProvisionModal(card)}
                        disabled={!canOpenModal}
                        className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 disabled:cursor-not-allowed disabled:hover:bg-indigo-600 text-xs font-medium text-white transition"
                      >
                        <PlusCircle className="w-3.5 h-3.5" />
                        {bound ? t('overview.editConfig') : t('overview.provision')}
                      </button>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Section 2: Concurrent VoWiFi SIM Line Workers */}
      <section className="space-y-4">
        <div>
          <h2 className="text-lg font-semibold text-white flex items-center gap-2">
            <Wifi className="w-5 h-5 text-emerald-400" />
            {t('overview.lines.title', { count: lines.length })}
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            {t('overview.lines.desc')}
          </p>
        </div>

        {lines.length === 0 ? (
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-8 text-center text-sm text-slate-400">
            {t('overview.noLines')}
          </div>
        ) : (
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {lines.map((line) => {
              const st = line.status || ({ phase: 'STOPPED', tunnel: {} } as any);
              const badge = PHASE_BADGE[st.phase] || PHASE_BADGE.STOPPED;
              const isRunning = st.phase !== 'STOPPED';
              const tun = st.tunnel || {};

              return (
                <div
                  key={line.id}
                  className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4 shadow-lg shadow-black/20"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="flex items-center gap-2">
                        <span className="text-base font-semibold text-white">{line.name}</span>
                        <span className="text-xs font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                          {line.msisdn || `${line.mcc}-${line.mnc}`}
                        </span>
                      </div>
                      <div className="text-xs text-slate-400 font-mono mt-1">
                        IMSI: {line.imsi} · ICCID: {line.iccid} · USB: {line.usb_port_path || t('overview.autoTrack')}
                      </div>
                    </div>
                    <span className={`px-2.5 py-1 text-xs font-medium rounded-full border ${badge.cls}`}>
                      {t(badge.labelKey)}
                    </span>
                  </div>

                  {/* Pipeline Progress Bar */}
                  <div className="grid grid-cols-4 gap-1.5 text-[11px]">
                    {[
                      { label: t('overview.step.usim'), ok: st.phase !== 'NO_CARD' && st.phase !== 'PIN_PROBLEM' && isRunning },
                      { label: t('overview.step.epdg'), ok: !!tun.epdg_addr || st.phase === 'OK' || st.phase === 'REGISTERING' },
                      { label: t('overview.step.ipsec'), ok: tun.state === 'CONNECTED' || st.phase === 'OK' },
                      { label: t('overview.step.ims'), ok: st.phase === 'OK' },
                    ].map((step, i) => (
                      <div
                        key={i}
                        className={`px-2 py-1.5 rounded-lg border text-center font-medium ${
                          step.ok
                            ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-300'
                            : 'bg-slate-950/60 border-slate-800 text-slate-500'
                        }`}
                      >
                        {step.label}
                      </div>
                    ))}
                  </div>

                  {/* Network & IMS Telemetry */}
                  <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 bg-slate-950/60 rounded-lg p-3 border border-slate-800/80 text-xs">
                    <div>
                      <div className="text-slate-500">{t('overview.telemetry.epdg')}</div>
                      <div className="font-mono text-slate-200 truncate" title={tun.epdg_fqdn}>
                        {tun.epdg_addr || line.epdg_override || `${line.mcc}-${line.mnc} 3GPP`}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">
                        {t('overview.telemetry.tunnelIp', { mode: tun.cp_mode_used || line.cp_mode })}
                      </div>
                      <div className="font-mono text-slate-200 truncate" title={tun.inner_ipv6 || tun.inner_ipv4}>
                        {tun.inner_ipv6 || tun.inner_ipv4 || '—'}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">{t('overview.telemetry.pcscf')}</div>
                      <div className="font-mono text-slate-200 truncate" title={(tun.pcscf || []).join(', ')}>
                        {(tun.pcscf && tun.pcscf[0]) || '—'}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">{t('overview.telemetry.smsc')}</div>
                      <div className="font-mono text-slate-300 truncate">{line.smsc || '—'}</div>
                    </div>
                    <div>
                      <div className="text-slate-500">{t('overview.telemetry.esp')}</div>
                      <div className="font-mono text-slate-300">
                        {tun.esp_packets_tx || 0} / {tun.esp_packets_rx || 0}
                      </div>
                    </div>
                    <div>
                      <div className="text-slate-500">{t('overview.telemetry.sipAccount')}</div>
                      <div className="font-mono text-indigo-300 truncate">
                        {line.sip_accounts?.[0]?.username || line.imsi}
                      </div>
                    </div>
                    <div className="col-span-2 sm:col-span-3 pt-1 border-t border-slate-800/60 flex items-center justify-between gap-2">
                      <span className="text-slate-500 shrink-0">{t('overview.telemetry.egress')}</span>
                      <span className="font-mono text-slate-300 truncate" title={formatLineProxyLabel(line)}>
                        {formatLineProxyLabel(line)}
                      </span>
                    </div>
                  </div>

                  {st.reason_text && st.phase !== 'OK' && st.phase !== 'STOPPED' && (
                    <div className="flex items-center gap-2 text-xs text-amber-300 bg-amber-500/10 border border-amber-500/20 rounded-lg px-3 py-2">
                      <AlertTriangle className="w-4 h-4 shrink-0" />
                      <span className="truncate">{st.reason_text}</span>
                    </div>
                  )}

                  {/* Per-SIM Independent Controls */}
                  <div className="flex items-center justify-between pt-1">
                    <div className="flex items-center gap-2">
                      {isRunning ? (
                        <>
                          <button
                            onClick={() => toggleLine(line, false)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 text-rose-300 border border-rose-500/30 text-xs font-medium transition"
                          >
                            <Power className="w-3.5 h-3.5" /> {t('overview.stop')}
                          </button>
                          <button
                            onClick={() => toggleLine(line, true)}
                            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs font-medium transition"
                          >
                            <RefreshCw className="w-3.5 h-3.5" /> {t('overview.reconnect')}
                          </button>
                        </>
                      ) : (
                        <button
                          onClick={() => toggleLine(line, true)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-medium transition"
                        >
                          <Power className="w-3.5 h-3.5" /> {t('overview.start')}
                        </button>
                      )}
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => {
                          resetProxyModalState();
                          setEditing({
                            ...line,
                            proxy_mode: line.proxy_mode || 'inherit',
                            socks5: { ...DEFAULT_LINE_SOCKS5, ...(line.socks5 || {}) },
                            notifications: {
                              ...(line.notifications || {}),
                              telegram: { ...DEFAULT_LINE_TELEGRAM, ...(line.notifications?.telegram || {}) },
                              smtp: { ...DEFAULT_LINE_SMTP, ...(line.notifications?.smtp || {}) },
                            },
                            pin: '',
                          });
                        }}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 border border-slate-700"
                      >
                        {t('overview.configure')}
                      </button>
                      <button
                        onClick={() => deleteLine(line)}
                        className="p-1.5 rounded-lg bg-slate-800/80 hover:bg-rose-500/20 text-slate-400 hover:text-rose-400 border border-slate-800 transition"
                        title={t('overview.deleteTitle')}
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </section>

      {/* Provision / Edit Modal */}
      {editing && (
        <div className="fixed inset-0 z-50 bg-black/70 backdrop-blur-sm flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveLine}
            className="w-full max-w-lg rounded-2xl border border-slate-800 bg-slate-900 p-6 space-y-4 shadow-2xl max-h-[90vh] overflow-y-auto"
          >
            <div className="flex items-center justify-between border-b border-slate-800 pb-3">
              <h3 className="text-base font-semibold text-white flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-indigo-400" />
                {editing.id
                  ? t('overview.modal.editTitle', { id: editing.id })
                  : t('overview.modal.activateTitle')}
              </h3>
              <button
                type="button"
                onClick={() => {
                  setEditing(null);
                  resetProxyModalState();
                }}
                className="text-slate-400 hover:text-white text-sm"
              >
                {t('common.close')}
              </button>
            </div>

            {errMsg && (
              <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">
                {errMsg}
              </div>
            )}

            <div className="grid grid-cols-2 gap-3 text-xs">
              <div>
                <label className="text-slate-400 block mb-1">{t('overview.modal.lineName')}</label>
                <input
                  value={editing.name || ''}
                  onChange={(e) => setEditing({ ...editing, name: e.target.value })}
                  required
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                />
              </div>
              <div>
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-400">{t('overview.modal.imei')}</label>
                  <button
                    type="button"
                    onClick={() => {
                      const dev = generateRandomDeviceProfile();
                      setEditing({
                        ...editing,
                        imei: dev.imei,
                        imeisv: '',
                        user_agent: dev.user_agent,
                      });
                    }}
                    className="text-[11px] text-indigo-400 hover:text-indigo-300 transition"
                  >
                    {t('overview.modal.randomImei')}
                  </button>
                </div>
                <input
                  value={editing.imei || ''}
                  onChange={(e) => setEditing({ ...editing, imei: e.target.value, imeisv: '' })}
                  required
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div className="col-span-2">
                <div className="flex items-center justify-between mb-1">
                  <label className="text-slate-400">{t('overview.modal.ua')}</label>
                  {editing.user_agent && (
                    <button
                      type="button"
                      onClick={() => setEditing({ ...editing, user_agent: '' })}
                      className="text-[11px] text-slate-400 hover:text-slate-200 transition"
                    >
                      {t('overview.modal.clearUa')}
                    </button>
                  )}
                </div>
                <input
                  list="line-ua-presets"
                  value={editing.user_agent || ''}
                  onChange={(e) => setEditing({ ...editing, user_agent: e.target.value })}
                  placeholder={t('overview.modal.uaPlaceholder', {
                    ua: defaultUserAgent || DEFAULT_SIP_USER_AGENT,
                  })}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
                <datalist id="line-ua-presets">
                  {DEVICE_PROFILE_PRESETS.map((preset) => (
                    <option key={preset.tac} value={preset.userAgent}>
                      {preset.label}
                    </option>
                  ))}
                </datalist>
              </div>
              <div>
                <label className="text-slate-400 block mb-1">{t('overview.modal.smsc')}</label>
                <input
                  value={editing.smsc || ''}
                  onChange={(e) => setEditing({ ...editing, smsc: e.target.value })}
                  placeholder={!editing.imsi ? t('overview.modal.smscPlaceholder') : '+447802002606'}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">{t('overview.modal.pin')}</label>
                <input
                  type="password"
                  value={editing.pin || ''}
                  onChange={(e) => setEditing({ ...editing, pin: e.target.value })}
                  placeholder={editing.has_pin ? t('overview.modal.pinSaved') : t('overview.modal.pinNone')}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 block mb-1">{t('overview.modal.cpMode')}</label>
                <select
                  value={editing.cp_mode || 'auto'}
                  onChange={(e) => setEditing({ ...editing, cp_mode: e.target.value })}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                >
                  <option value="auto">{t('overview.modal.cpAuto')}</option>
                  <option value="v6">{t('overview.modal.cpV6')}</option>
                  <option value="dual">{t('overview.modal.cpDual')}</option>
                  <option value="v4">{t('overview.modal.cpV4')}</option>
                </select>
              </div>
              <div>
                <label className="text-slate-400 block mb-1">{t('overview.modal.epdgOverride')}</label>
                <input
                  value={editing.epdg_override || ''}
                  onChange={(e) => setEditing({ ...editing, epdg_override: e.target.value })}
                  placeholder={t('overview.modal.epdgOverridePlaceholder')}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <label className="text-slate-400 flex items-center min-h-[22px] mb-1">{t('overview.modal.sipUser')}</label>
                <input
                  value={editing.sip_accounts?.[0]?.username || ''}
                  onChange={(e) =>
                    setEditing({
                      ...editing,
                      sip_accounts: [
                        { username: e.target.value, password: editing.sip_accounts?.[0]?.password || '' },
                      ],
                    })
                  }
                  required
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>
              <div>
                <div className="flex items-center justify-between gap-2 min-h-[22px] mb-1">
                  <label className="text-slate-400" htmlFor="sip-password-input">
                    {t('overview.modal.sipPass')}
                  </label>
                  <button
                    type="button"
                    onClick={() => {
                      try {
                        setEditing({
                          ...editing,
                          sip_accounts: [
                            {
                              username: editing.sip_accounts?.[0]?.username || '',
                              password: generateRandomSIPPassword(),
                            },
                          ],
                        });
                      } catch {
                        // Ignore if browser crypto API is unavailable
                      }
                    }}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-medium text-slate-200 transition shrink-0"
                  >
                    <RefreshCw className="w-3 h-3" />
                    {t('settings.tokenGenerate')}
                  </button>
                </div>
                <input
                  id="sip-password-input"
                  type="text"
                  value={
                    sipPassFocused
                      ? editing.sip_accounts?.[0]?.password || ''
                      : (editing.sip_accounts?.[0]?.password || '').length > 0
                        ? MASKED_SECRET
                        : ''
                  }
                  onFocus={() => setSipPassFocused(true)}
                  onBlur={() => setSipPassFocused(false)}
                  onChange={(e) => {
                    if (!sipPassFocused) return;
                    setEditing({
                      ...editing,
                      sip_accounts: [
                        { username: editing.sip_accounts?.[0]?.username || '', password: e.target.value },
                      ],
                    });
                  }}
                  autoComplete="off"
                  autoCorrect="off"
                  autoCapitalize="off"
                  spellCheck={false}
                  required={!editing.id}
                  placeholder={editing.id ? t('overview.modal.sipPassExisting') : t('overview.modal.sipPassNew')}
                  className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                />
              </div>

              <div className="col-span-2 pt-3 mt-1 border-t border-slate-800 space-y-3">
                <div className="flex items-center justify-between gap-2">
                  <label className="text-slate-200 font-medium flex items-center gap-1.5">
                    <Globe className="w-4 h-4 text-indigo-400" />
                    {t('overview.modal.proxySection')}
                  </label>
                  {((editing.proxy_mode || 'inherit') === 'custom' ||
                    ((editing.proxy_mode || 'inherit') === 'inherit' && globalSocks5?.enabled)) && (
                    <button
                      type="button"
                      disabled={testingProxy}
                      onClick={handleTestLineProxy}
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-medium text-slate-100 transition disabled:opacity-60"
                    >
                      {testingProxy ? <Loader2 className="w-3 h-3 animate-spin" /> : <Globe className="w-3 h-3 text-indigo-400" />}
                      {testingProxy ? t('overview.modal.testing') : t('overview.modal.testProxy')}
                    </button>
                  )}
                </div>

                <div>
                  <label className="text-slate-400 block mb-1">{t('overview.modal.proxyMode')}</label>
                  <select
                    value={editing.proxy_mode || 'inherit'}
                    onChange={(e) => {
                      setProxyTestResult(null);
                      setEditing({
                        ...editing,
                        proxy_mode: e.target.value as ProxyMode,
                        socks5: { ...DEFAULT_LINE_SOCKS5, ...(editing.socks5 || {}) },
                      });
                    }}
                    className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                  >
                    <option value="inherit">
                      {t('overview.proxy.inheritOption', {
                        value:
                          globalSocks5?.enabled && globalSocks5.address
                            ? `SOCKS5 ${globalSocks5.address}`
                            : t('overview.proxy.globalDirect'),
                      })}
                    </option>
                    <option value="direct">{t('overview.proxy.directOption')}</option>
                    <option value="custom">{t('overview.proxy.customOption')}</option>
                  </select>
                </div>

                {(editing.proxy_mode || 'inherit') === 'custom' && (() => {
                  const ls5: SOCKS5Config = { ...DEFAULT_LINE_SOCKS5, ...(editing.socks5 || {}) };
                  const updateLineSocks5 = (patch: Partial<SOCKS5Config>) =>
                    setEditing({ ...editing, socks5: { ...ls5, ...patch } });
                  return (
                    <div className="grid grid-cols-2 gap-3">
                      <div>
                        <label className="text-slate-400 block mb-1">{t('overview.modal.proxyAddress')}</label>
                        <input
                          value={ls5.address || ''}
                          onChange={(e) => updateLineSocks5({ address: e.target.value })}
                          placeholder={t('overview.modal.proxyAddressPlaceholder')}
                          className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                        />
                      </div>
                      <div>
                        <label className="text-slate-400 block mb-1">{t('overview.modal.family')}</label>
                        <select
                          value={ls5.ip_family || 'prefer_ipv4'}
                          onChange={(e) => updateLineSocks5({ ip_family: e.target.value })}
                          className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                        >
                          <option value="prefer_ipv4">{t('overview.modal.prefer4')}</option>
                          <option value="prefer_ipv6">{t('overview.modal.prefer6')}</option>
                          <option value="ipv4_only">{t('overview.modal.ipv4Only')}</option>
                          <option value="ipv6_only">{t('overview.modal.ipv6Only')}</option>
                        </select>
                      </div>
                      <div>
                        <label className="text-slate-400 block mb-1">{t('overview.modal.usernameOptional')}</label>
                        <input
                          value={ls5.username || ''}
                          onChange={(e) => updateLineSocks5({ username: e.target.value })}
                          placeholder={t('overview.modal.noAuthPlaceholder')}
                          className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                        />
                      </div>
                      <div>
                        <div className="flex items-center justify-between mb-1">
                          <label className="text-slate-400">{t('overview.modal.passwordOptional')}</label>
                          {ls5.has_password && (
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
                              {clearSocks5Password ? t('overview.modal.cancelClear') : t('overview.modal.clearPassword')}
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
                              ? t('overview.modal.clearOnSave')
                              : ls5.has_password
                                ? t('overview.modal.savedKeep')
                                : t('overview.modal.noAuthPlaceholder')
                          }
                          className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                        />
                      </div>
                      <div className="col-span-2">
                        <label className="text-slate-400 block mb-1">{t('overview.modal.remoteDns')}</label>
                        <input
                          value={ls5.remote_dns || ''}
                          onChange={(e) => updateLineSocks5({ remote_dns: e.target.value })}
                          placeholder={t('overview.modal.remoteDnsPlaceholder')}
                          className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                        />
                      </div>
                    </div>
                  );
                })()}

                {proxyTestResult && (
                  <div
                    className={`rounded-lg border p-2.5 text-[11px] space-y-1.5 ${
                      proxyTestResult.ok
                        ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-200'
                        : 'bg-rose-500/10 border-rose-500/30 text-rose-200'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-1.5 font-medium">
                        {proxyTestResult.ok ? (
                          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                        ) : (
                          <XCircle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                        )}
                        <span>{proxyTestResult.ok ? proxyTestResult.message : proxyTestResult.error}</span>
                      </div>
                      {proxyTestResult.latency_ms > 0 && (
                        <span className="font-mono shrink-0">{proxyTestResult.latency_ms} ms</span>
                      )}
                    </div>
                    <div className="flex flex-wrap gap-1.5 font-mono text-[10px]">
                      <span>{t('overview.modal.tcpResult', { value: proxyTestResult.tcp_ok ? 'OK' : 'FAIL' })}</span>
                      <span>· {t('overview.modal.udpAssocResult', { value: proxyTestResult.udp_associate_ok ? 'OK' : 'FAIL' })}</span>
                      <span>· {t('overview.modal.udpRoundtripResult', { value: proxyTestResult.udp_roundtrip_ok ? 'OK' : 'FAIL' })}</span>
                      {proxyTestResult.relay_addr && (
                        <span>· {t('overview.modal.relayResult', { addr: proxyTestResult.relay_addr })}</span>
                      )}
                      {proxyTestResult.resolved_ips && proxyTestResult.resolved_ips.length > 0 && (
                        <span>
                          · {t('overview.modal.epdgIpResult', { ips: proxyTestResult.resolved_ips.join(', ') })}
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </div>

              <div className="col-span-2 pt-3 mt-1 border-t border-slate-800 space-y-3">
                <label className="text-slate-200 font-medium flex items-center gap-1.5">
                  <Bell className="w-4 h-4 text-indigo-400" />
                  {t('overview.modal.notifySection')}
                </label>

                {(() => {
                  const lineTg: LineTelegramConfig = {
                    ...DEFAULT_LINE_TELEGRAM,
                    ...(editing.notifications?.telegram || {}),
                  };
                  const updateLineTelegram = (patch: Partial<LineTelegramConfig>) =>
                    setEditing({
                      ...editing,
                      notifications: {
                        ...(editing.notifications || {}),
                        telegram: { ...lineTg, ...patch },
                      },
                    });
                  const pushMode: NotifyTargetMode = lineTg.push_mode || 'global';
                  const alertMode: NotifyTargetMode = lineTg.alert_mode || 'global';
                  const usesDedicatedTarget =
                    pushMode === 'custom' ||
                    pushMode === 'both' ||
                    alertMode === 'custom' ||
                    alertMode === 'both';
                  const hasEffectiveLineToken =
                    lineBotToken.trim().length > 0 ||
                    (Boolean(lineTg.has_token) && !clearLineBotToken);
                  const hasEffectiveLineChatId = (lineTg.chat_id || '').trim().length > 0;
                  const showEmptyCustomWarning =
                    usesDedicatedTarget && !hasEffectiveLineToken && !hasEffectiveLineChatId;
                  const showGlobalDisabledHint =
                    !globalTelegram.enabled && (pushMode !== 'off' || alertMode !== 'off');
                  const showAlertMasterOffHint =
                    globalTelegram.enabled && !globalTelegram.disconnect_alert && alertMode !== 'off';

                  return (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3.5 space-y-3">
                      <div className="flex items-center gap-2 text-xs font-semibold text-white">
                        <Bot className="w-4 h-4 text-sky-400" />
                        {t('overview.modal.telegramTitle')}
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="text-slate-400 block mb-1" htmlFor="line-tg-push-mode">
                            {t('overview.modal.pushTarget')}
                          </label>
                          <select
                            id="line-tg-push-mode"
                            value={pushMode}
                            onChange={(e) =>
                              updateLineTelegram({ push_mode: e.target.value as NotifyTargetMode })
                            }
                            className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                          >
                            <option value="global">{t('overview.notifyTarget.global')}</option>
                            <option value="custom">{t('overview.notifyTarget.custom')}</option>
                            <option value="both">{t('overview.notifyTarget.both')}</option>
                            <option value="off">{t('overview.notifyTarget.off')}</option>
                          </select>
                        </div>
                        <div>
                          <label className="text-slate-400 block mb-1" htmlFor="line-tg-alert-mode">
                            {t('overview.modal.alertTarget')}
                          </label>
                          <select
                            id="line-tg-alert-mode"
                            value={alertMode}
                            onChange={(e) =>
                              updateLineTelegram({ alert_mode: e.target.value as NotifyTargetMode })
                            }
                            className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                          >
                            <option value="global">{t('overview.notifyTarget.global')}</option>
                            <option value="custom">{t('overview.notifyTarget.custom')}</option>
                            <option value="both">{t('overview.notifyTarget.both')}</option>
                            <option value="off">{t('overview.notifyTarget.off')}</option>
                          </select>
                        </div>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <div className="flex items-center justify-between mb-1">
                            <label className="text-slate-400" htmlFor="line-tg-bot-token">
                              {t('settings.botToken')}
                            </label>
                            {lineTg.has_token && (
                              <button
                                type="button"
                                onClick={() => {
                                  setClearLineBotToken(!clearLineBotToken);
                                  if (!clearLineBotToken) setLineBotToken('');
                                }}
                                className={`text-[11px] transition ${
                                  clearLineBotToken
                                    ? 'text-amber-300'
                                    : 'text-slate-400 hover:text-rose-300'
                                }`}
                              >
                                {clearLineBotToken
                                  ? t('settings.cancelClearToken')
                                  : t('settings.clearToken')}
                              </button>
                            )}
                          </div>
                          <input
                            id="line-tg-bot-token"
                            type="password"
                            value={lineBotToken}
                            disabled={clearLineBotToken}
                            autoComplete="new-password"
                            onChange={(e) => {
                              setLineBotToken(e.target.value);
                              if (clearLineBotToken) setClearLineBotToken(false);
                            }}
                            placeholder={
                              clearLineBotToken
                                ? t('settings.tokenClearOnSave')
                                : lineTg.has_token
                                  ? t('settings.savedKeep')
                                  : t('settings.botToken')
                            }
                            className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100 disabled:opacity-50"
                          />
                        </div>
                        <div>
                          <label className="text-slate-400 block mb-1" htmlFor="line-tg-chat-id">
                            {t('settings.telegramChatId')}
                          </label>
                          <input
                            id="line-tg-chat-id"
                            value={lineTg.chat_id || ''}
                            onChange={(e) => updateLineTelegram({ chat_id: e.target.value })}
                            placeholder="Chat ID"
                            className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                          />
                        </div>
                      </div>

                      <p className="text-[11px] text-slate-500">
                        {t('overview.modal.telegramFallbackHint')}
                      </p>

                      {showEmptyCustomWarning && (
                        <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-200">
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                          <span>{t('overview.modal.telegramEmptyCustomWarn')}</span>
                        </div>
                      )}

                      {showGlobalDisabledHint ? (
                        <p className="text-[11px] text-amber-300">
                          {t('overview.modal.telegramGlobalDisabledHint')}
                        </p>
                      ) : (
                        showAlertMasterOffHint && (
                          <p className="text-[11px] text-amber-300">
                            {t('overview.modal.telegramAlertMasterOffHint')}
                          </p>
                        )
                      )}
                    </div>
                  );
                })()}

                {(() => {
                  const lineSMTP: LineSMTPConfig = {
                    ...DEFAULT_LINE_SMTP,
                    ...(editing.notifications?.smtp || {}),
                  };
                  const updateLineSMTP = (patch: Partial<LineSMTPConfig>) =>
                    setEditing({
                      ...editing,
                      notifications: {
                        ...(editing.notifications || {}),
                        smtp: { ...lineSMTP, ...patch },
                      },
                    });
                  const smtpPushMode: NotifyTargetMode = lineSMTP.push_mode || 'global';
                  const smtpAlertMode: NotifyTargetMode = lineSMTP.alert_mode || 'global';
                  const usesDedicatedSMTP =
                    smtpPushMode === 'custom' ||
                    smtpPushMode === 'both' ||
                    smtpAlertMode === 'custom' ||
                    smtpAlertMode === 'both';
                  const hasEffectiveLineTo = (lineSMTP.to || '').trim().length > 0;
                  const showEmptySMTPWarning = usesDedicatedSMTP && !hasEffectiveLineTo;
                  const showSMTPGlobalDisabledHint =
                    !globalSMTP.enabled && (smtpPushMode !== 'off' || smtpAlertMode !== 'off');
                  const showSMTPAlertMasterOffHint =
                    globalSMTP.enabled && !globalSMTP.disconnect_alert && smtpAlertMode !== 'off';

                  return (
                    <div className="rounded-xl border border-slate-800 bg-slate-950/40 p-3.5 space-y-3">
                      <div className="flex items-center gap-2 text-xs font-semibold text-white">
                        <Mail className="w-4 h-4 text-emerald-400" />
                        {t('overview.modal.smtpTitle')}
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                        <div>
                          <label className="text-slate-400 block mb-1" htmlFor="line-smtp-push-mode">
                            {t('overview.modal.pushTarget')}
                          </label>
                          <select
                            id="line-smtp-push-mode"
                            value={smtpPushMode}
                            onChange={(e) =>
                              updateLineSMTP({ push_mode: e.target.value as NotifyTargetMode })
                            }
                            className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                          >
                            <option value="global">{t('overview.notifyTarget.global')}</option>
                            <option value="custom">{t('overview.notifyTarget.custom')}</option>
                            <option value="both">{t('overview.notifyTarget.both')}</option>
                            <option value="off">{t('overview.notifyTarget.off')}</option>
                          </select>
                        </div>
                        <div>
                          <label className="text-slate-400 block mb-1" htmlFor="line-smtp-alert-mode">
                            {t('overview.modal.alertTarget')}
                          </label>
                          <select
                            id="line-smtp-alert-mode"
                            value={smtpAlertMode}
                            onChange={(e) =>
                              updateLineSMTP({ alert_mode: e.target.value as NotifyTargetMode })
                            }
                            className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-slate-100"
                          >
                            <option value="global">{t('overview.notifyTarget.global')}</option>
                            <option value="custom">{t('overview.notifyTarget.custom')}</option>
                            <option value="both">{t('overview.notifyTarget.both')}</option>
                            <option value="off">{t('overview.notifyTarget.off')}</option>
                          </select>
                        </div>
                      </div>

                      <div>
                        <label className="text-slate-400 block mb-1" htmlFor="line-smtp-to">
                          {t('overview.modal.smtpTo')}
                        </label>
                        <input
                          id="line-smtp-to"
                          value={lineSMTP.to || ''}
                          onChange={(e) => updateLineSMTP({ to: e.target.value })}
                          placeholder={t('overview.modal.smtpToPlaceholder')}
                          className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 font-mono text-slate-100"
                        />
                      </div>

                      {showEmptySMTPWarning && (
                        <div className="flex items-start gap-2 rounded-lg border border-amber-500/30 bg-amber-500/10 px-2.5 py-2 text-[11px] text-amber-200">
                          <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                          <span>{t('overview.modal.smtpEmptyCustomWarn')}</span>
                        </div>
                      )}

                      {showSMTPGlobalDisabledHint ? (
                        <p className="text-[11px] text-amber-300">
                          {t('overview.modal.smtpGlobalDisabledHint')}
                        </p>
                      ) : (
                        showSMTPAlertMasterOffHint && (
                          <p className="text-[11px] text-amber-300">
                            {t('overview.modal.smtpAlertMasterOffHint')}
                          </p>
                        )
                      )}
                    </div>
                  );
                })()}
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-3 border-t border-slate-800">
              <button
                type="button"
                onClick={() => {
                  setEditing(null);
                  resetProxyModalState();
                }}
                className="px-4 py-2 rounded-lg bg-slate-800 text-xs text-slate-300"
              >
                {t('common.cancel')}
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white"
              >
                {saving
                  ? editing.id && editing.enabled === false
                    ? t('overview.modal.savingOnly')
                    : t('overview.modal.saving')
                  : editing.id && editing.enabled === false
                    ? t('overview.modal.saveOnly')
                    : t('overview.modal.saveActivate')}
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
