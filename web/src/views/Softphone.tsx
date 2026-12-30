import React, { useEffect, useRef, useState } from 'react';
import { Phone, PhoneCall, PhoneIncoming, PhoneOff, PhoneOutgoing, Volume2 } from 'lucide-react';
import { useGatewayStore } from '../store/useGatewayStore';
import { useT } from '../i18n/useT';
import type { ActiveCall, CallRecord } from '../types';

type LocalCallState = 'idle' | 'dialing' | 'ringing' | 'connected';

interface BrowserCallMeta {
  peer: string;
  lineId: string;
  direction: 'in' | 'out';
}

function formatDuration(ms: number): string {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  if (hrs > 0) return `${pad(hrs)}:${pad(mins)}:${pad(secs)}`;
  return `${pad(mins)}:${pad(secs)}`;
}

export const Softphone: React.FC = () => {
  const t = useT();
  const { lines, calls, activeCalls, incomingCall, setIncomingCall } = useGatewayStore();
  const [selectedLineID, setSelectedLineID] = useState('');
  const [dialNumber, setDialNumber] = useState('');
  const [callState, setCallState] = useState<LocalCallState>('idle');
  const [browserCallMeta, setBrowserCallMeta] = useState<BrowserCallMeta | null>(null);
  const [browserAnsweredAtMs, setBrowserAnsweredAtMs] = useState<number | null>(null);
  const [micDenied, setMicDenied] = useState(false);
  const [statusText, setStatusText] = useState(() => t('softphone.ready'));
  const [nowMs, setNowMs] = useState(() => Date.now());

  const wsRef = useRef<WebSocket | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const micStreamRef = useRef<MediaStream | null>(null);
  const playTimeRef = useRef<number>(0);
  const browserAnsweredAtRef = useRef<number | null>(null);

  useEffect(() => {
    if (!selectedLineID && lines.length > 0) {
      const reg = lines.find((l) => l.status?.phase === 'OK') || lines[0];
      setSelectedLineID(reg.id);
    }
  }, [lines, selectedLineID]);

  useEffect(() => {
    return () => {
      cleanupAudioAndWS();
    };
  }, []);

  const hasTickingCall =
    callState === 'connected' ||
    activeCalls.some((c) => c.state === 'connected') ||
    calls.some((c) => c.status === 'answered' && !!c.answered_at);

  useEffect(() => {
    if (!hasTickingCall) return;
    setNowMs(Date.now());
    const timer = window.setInterval(() => setNowMs(Date.now()), 250);
    return () => window.clearInterval(timer);
  }, [hasTickingCall]);

  const cleanupAudioAndWS = () => {
    if (micStreamRef.current) {
      micStreamRef.current.getTracks().forEach((tr) => tr.stop());
      micStreamRef.current = null;
    }
    if (audioCtxRef.current) {
      audioCtxRef.current.close().catch(() => {});
      audioCtxRef.current = null;
    }
    if (wsRef.current) {
      wsRef.current.close();
      wsRef.current = null;
    }
    playTimeRef.current = 0;
  };

  const resetLocalCall = () => {
    setCallState('idle');
    browserAnsweredAtRef.current = null;
    setBrowserAnsweredAtMs(null);
    setBrowserCallMeta(null);
    setMicDenied(false);
  };

  const openAudioPipeline = async (onReady: (ws: WebSocket) => void) => {
    cleanupAudioAndWS();
    const ctx = new AudioContext({ sampleRate: 8000 });
    audioCtxRef.current = ctx;

    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws/phone`);
    ws.binaryType = 'arraybuffer';
    wsRef.current = ws;

    ws.onopen = async () => {
      try {
        const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
        micStreamRef.current = stream;
        setMicDenied(false);
        const src = ctx.createMediaStreamSource(stream);
        const proc = ctx.createScriptProcessor(256, 1, 1);
        const pcmAcc: number[] = [];

        proc.onaudioprocess = (e) => {
          if (ws.readyState !== WebSocket.OPEN) return;
          const ch = e.inputBuffer.getChannelData(0);
          for (let i = 0; i < ch.length; i++) {
            const s = Math.max(-1, Math.min(1, ch[i]));
            pcmAcc.push(s < 0 ? s * 0x8000 : s * 0x7fff);
          }
          while (pcmAcc.length >= 160) {
            const frame = pcmAcc.splice(0, 160);
            const buf = new ArrayBuffer(320);
            const view = new DataView(buf);
            for (let j = 0; j < 160; j++) {
              view.setInt16(j * 2, frame[j], true);
            }
            ws.send(buf);
          }
        };
        src.connect(proc);
        proc.connect(ctx.destination);
      } catch {
        setMicDenied(true);
        setStatusText(t('softphone.micDenied'));
      }
      onReady(ws);
    };

    ws.onmessage = (ev) => {
      if (ev.data instanceof ArrayBuffer) {
        const view = new DataView(ev.data);
        const samples = view.byteLength / 2;
        if (samples <= 0 || !audioCtxRef.current) return;
        const audioBuf = audioCtxRef.current.createBuffer(1, samples, 8000);
        const ch = audioBuf.getChannelData(0);
        for (let i = 0; i < samples; i++) {
          ch[i] = view.getInt16(i * 2, true) / 32768;
        }
        const node = audioCtxRef.current.createBufferSource();
        node.buffer = audioBuf;
        node.connect(audioCtxRef.current.destination);
        const now = audioCtxRef.current.currentTime;
        if (playTimeRef.current < now) playTimeRef.current = now + 0.02;
        node.start(playTimeRef.current);
        playTimeRef.current += audioBuf.duration;
        return;
      }
      try {
        const msg = JSON.parse(ev.data);
        if (msg.event === 'dialing') {
          setCallState('dialing');
          browserAnsweredAtRef.current = null;
          setBrowserAnsweredAtMs(null);
          setStatusText(t('softphone.dialing'));
        } else if (msg.event === 'ringing') {
          setCallState('ringing');
          setStatusText(t('softphone.ringingOut'));
        } else if (msg.event === 'connected') {
          const ts = Date.now();
          browserAnsweredAtRef.current = ts;
          setBrowserAnsweredAtMs(ts);
          setNowMs(ts);
          setCallState('connected');
          setStatusText(t('softphone.connected'));
        } else if (msg.event === 'ended' || msg.event === 'error') {
          const ansTs = browserAnsweredAtRef.current;
          if (ansTs !== null) {
            const duration = formatDuration(Date.now() - ansTs);
            setStatusText(t('softphone.endedWithDuration', { duration }));
          } else {
            setStatusText(msg.error || msg.reason || t('softphone.ended'));
          }
          resetLocalCall();
          setIncomingCall(null);
          cleanupAudioAndWS();
        }
      } catch {
        // ignore malformed frames
      }
    };
  };

  const handleDial = () => {
    const target = dialNumber.trim();
    if (!selectedLineID || !target) return;
    browserAnsweredAtRef.current = null;
    setBrowserAnsweredAtMs(null);
    setBrowserCallMeta({ peer: target, lineId: selectedLineID, direction: 'out' });
    setMicDenied(false);
    setCallState('dialing');
    setStatusText(t('softphone.dialing'));
    void openAudioPipeline((ws) => {
      ws.send(JSON.stringify({ action: 'dial', line_id: selectedLineID, to: target }));
    });
  };

  const handleAnswerIncoming = () => {
    if (!incomingCall) return;
    const { call_id: cid, caller, line_id: lineId } = incomingCall;
    browserAnsweredAtRef.current = null;
    setBrowserAnsweredAtMs(null);
    setBrowserCallMeta({ peer: caller, lineId, direction: 'in' });
    setMicDenied(false);
    void openAudioPipeline((ws) => {
      ws.send(JSON.stringify({ action: 'answer', call_id: cid }));
      setIncomingCall(null);
    });
  };

  const handleHangup = () => {
    const incomingCID = incomingCall?.call_id || '';
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ action: 'hangup', call_id: incomingCID }));
    } else if (incomingCID) {
      const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
      const tmpWs = new WebSocket(`${proto}//${window.location.host}/ws/phone`);
      const fallbackTimer = window.setTimeout(() => tmpWs.close(), 3000);
      const finishTmp = () => {
        window.clearTimeout(fallbackTimer);
        tmpWs.close();
      };
      tmpWs.onopen = () => {
        tmpWs.send(JSON.stringify({ action: 'hangup', call_id: incomingCID }));
      };
      tmpWs.onmessage = finishTmp;
      tmpWs.onerror = finishTmp;
    }
    const ansTs = browserAnsweredAtRef.current;
    if (ansTs !== null) {
      const duration = formatDuration(Date.now() - ansTs);
      setStatusText(t('softphone.endedWithDuration', { duration }));
    } else {
      setStatusText(t('softphone.hungUp'));
    }
    setIncomingCall(null);
    resetLocalCall();
    cleanupAudioAndWS();
  };

  const pressDigit = (d: string) => {
    setDialNumber((prev) => prev + d);
    if (callState === 'connected' && wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ action: 'dtmf', digit: d }));
    }
  };

  const externalOrOtherActiveCalls = activeCalls.filter(
    (c) => !(c.direction === 'in' && c.state === 'ringing') && (c.via === 'sip' || callState === 'idle'),
  );

  const getActiveCallDuration = (c: ActiveCall): string | null => {
    if (c.state !== 'connected') return null;
    const anchor = c.client_anchor_ms ?? (c.answered_at ? Date.parse(c.answered_at) : NaN);
    if (Number.isNaN(anchor)) return null;
    return formatDuration(nowMs - anchor);
  };

  const getCdrDuration = (c: CallRecord): string | null => {
    if (!c.answered_at) return null;
    const ansMs = Date.parse(c.answered_at);
    if (Number.isNaN(ansMs)) return null;
    if (c.ended_at) {
      const endMs = Date.parse(c.ended_at);
      if (Number.isNaN(endMs) || endMs < ansMs) return null;
      return formatDuration(endMs - ansMs);
    }
    if (c.status === 'answered') {
      const live = activeCalls.find((a) => a.db_record_id === c.id);
      if (live?.client_anchor_ms !== undefined) {
        return formatDuration(nowMs - live.client_anchor_ms);
      }
      return formatDuration(nowMs - ansMs);
    }
    return null;
  };

  const stateBadgeStyle = (state: 'idle' | 'dialing' | 'ringing' | 'connected'): string => {
    switch (state) {
      case 'ringing':
        return 'bg-amber-500/15 text-amber-300 border-amber-500/40 animate-pulse';
      case 'connected':
        return 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40';
      case 'dialing':
        return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
      default:
        return 'bg-slate-800 text-slate-400 border-slate-700';
    }
  };

  const cdrStatusLabel = (status: string): string => {
    const key = `softphone.cdr.${status}`;
    const val = t(key);
    return val === key ? status : val;
  };

  const cdrStatusStyle = (status: string): string => {
    if (status === 'answered' || status === 'ended') {
      return 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30';
    }
    if (status === 'ringing') {
      return 'bg-amber-500/15 text-amber-300 border-amber-500/40';
    }
    if (status === 'dialing') {
      return 'bg-sky-500/15 text-sky-300 border-sky-500/40';
    }
    if (status === 'missed' || status === 'rejected' || status === 'busy' || status === 'failed') {
      return 'bg-rose-500/10 text-rose-300 border-rose-500/30';
    }
    return 'bg-slate-800 text-slate-300 border-slate-700';
  };

  // Determine the single summary pill in the Softphone header.
  const headerPrimaryExternal = externalOrOtherActiveCalls[0];
  let headerBadgeText = t('softphone.state.ready');
  let headerBadgeClass = stateBadgeStyle('idle');
  if (callState !== 'idle') {
    headerBadgeText = t(`softphone.state.${callState}`);
    headerBadgeClass = stateBadgeStyle(callState);
  } else if (incomingCall) {
    headerBadgeText = t('softphone.state.ringing');
    headerBadgeClass = stateBadgeStyle('ringing');
  } else if (headerPrimaryExternal) {
    if (headerPrimaryExternal.via === 'sip' && headerPrimaryExternal.direction === 'out') {
      headerBadgeText = t('softphone.initiatedBySip');
      headerBadgeClass =
        headerPrimaryExternal.state === 'ringing'
          ? stateBadgeStyle('ringing')
          : 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40';
    } else if (headerPrimaryExternal.via === 'sip' && headerPrimaryExternal.direction === 'in') {
      headerBadgeText = t('softphone.answeredBySip');
      headerBadgeClass = 'bg-indigo-500/15 text-indigo-300 border-indigo-500/40';
    } else {
      headerBadgeText = t(`softphone.state.${headerPrimaryExternal.state}`);
      headerBadgeClass = stateBadgeStyle(headerPrimaryExternal.state);
    }
  }

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      {/* Left Dialer Pad */}
      <div className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 space-y-5">
        <div className="flex items-center justify-between gap-2">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <PhoneCall className="w-5 h-5 text-emerald-400" />
            {t('softphone.title')}
          </h3>
          <div className="flex items-center gap-2">
            <span className={`px-2.5 py-0.5 rounded-full border text-[11px] font-medium ${headerBadgeClass}`}>
              {headerBadgeText}
            </span>
            <Volume2 className="w-4 h-4 text-slate-400" />
          </div>
        </div>

        {/* Incoming call alert (ringing, no talk timer) */}
        {incomingCall && (
          <div className="p-4 rounded-xl bg-amber-500/15 border border-amber-500/40 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-amber-200 text-sm font-semibold min-w-0">
                <PhoneIncoming className="w-4 h-4 shrink-0 text-amber-300 animate-pulse" />
                <span className="truncate">
                  {t('softphone.incoming', { caller: incomingCall.caller, lineId: incomingCall.line_id })}
                </span>
              </div>
              <span className="px-2 py-0.5 rounded-full bg-amber-500/20 border border-amber-400/40 text-amber-200 text-[11px] font-semibold shrink-0 animate-pulse">
                {t('softphone.state.ringing')}
              </span>
            </div>
            <div className="flex gap-2">
              <button
                onClick={handleAnswerIncoming}
                className="flex-1 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold"
              >
                {t('softphone.answer')}
              </button>
              <button
                onClick={handleHangup}
                className="flex-1 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-semibold"
              >
                {t('softphone.reject')}
              </button>
            </div>
          </div>
        )}

        {/* Local browser active call card */}
        {callState !== 'idle' && (
          <div
            className={`p-3.5 rounded-xl border space-y-1.5 ${
              callState === 'ringing'
                ? 'bg-amber-500/10 border-amber-500/35'
                : callState === 'connected'
                  ? 'bg-emerald-500/10 border-emerald-500/35'
                  : 'bg-sky-500/10 border-sky-500/35'
            }`}
          >
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-slate-100 min-w-0">
                {browserCallMeta?.direction === 'in' ? (
                  <PhoneIncoming className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                ) : (
                  <PhoneOutgoing className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                )}
                <span className="font-mono truncate">
                  {browserCallMeta?.peer || t('softphone.unknownNumber')}
                </span>
                {browserCallMeta?.lineId && (
                  <span className="text-slate-400 font-normal shrink-0">
                    {t('softphone.line', { id: browserCallMeta.lineId })}
                  </span>
                )}
              </div>
              <span className={`px-2 py-0.5 rounded-full border text-[11px] font-medium shrink-0 ${stateBadgeStyle(callState)}`}>
                {t(`softphone.state.${callState}`)}
              </span>
            </div>
            {callState === 'connected' && browserAnsweredAtMs !== null && (
              <div className="flex items-center justify-between text-xs pt-0.5">
                <span className="text-slate-400">{t('softphone.callDuration')}</span>
                <span className="font-mono text-sm font-semibold text-emerald-300">
                  {formatDuration(nowMs - browserAnsweredAtMs)}
                </span>
              </div>
            )}
            {micDenied && <div className="text-[11px] text-amber-300">{t('softphone.micDenied')}</div>}
          </div>
        )}

        {/* External SIP or other active calls */}
        {externalOrOtherActiveCalls.map((c) => {
          const duration = getActiveCallDuration(c);
          const isSipInitiated = c.direction === 'out' && c.via === 'sip';
          const isSipAnswered = c.direction === 'in' && c.via === 'sip';
          return (
            <div
              key={c.call_id}
              className="p-3.5 rounded-xl border border-indigo-500/35 bg-indigo-500/10 space-y-1.5"
            >
              <div className="flex items-center justify-between gap-2 flex-wrap">
                <div className="flex items-center gap-1.5">
                  {isSipInitiated && (
                    <span className="px-2 py-0.5 rounded-full bg-indigo-500/20 border border-indigo-400/40 text-indigo-200 text-[11px] font-semibold">
                      {t('softphone.initiatedBySip')}
                    </span>
                  )}
                  {isSipAnswered && (
                    <span className="px-2 py-0.5 rounded-full bg-indigo-500/20 border border-indigo-400/40 text-indigo-200 text-[11px] font-semibold">
                      {t('softphone.answeredBySip')}
                    </span>
                  )}
                  <span className={`px-2 py-0.5 rounded-full border text-[11px] font-medium ${stateBadgeStyle(c.state)}`}>
                    {t(`softphone.state.${c.state}`)}
                  </span>
                </div>
                {c.sip_user && (
                  <span className="text-[11px] font-mono text-indigo-200/80">
                    {t('softphone.sipUser', { user: c.sip_user })}
                  </span>
                )}
              </div>
              <div className="flex items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 text-slate-100 min-w-0">
                  {c.direction === 'in' ? (
                    <PhoneIncoming className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  ) : (
                    <PhoneOutgoing className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
                  )}
                  <span className="font-mono text-sm truncate">
                    {c.peer || t('softphone.unknownNumber')}
                  </span>
                  <span className="text-slate-400 shrink-0">
                    {t('softphone.line', { id: c.line_id })}
                  </span>
                </div>
                {duration !== null && (
                  <div className="flex items-center gap-1.5 shrink-0">
                    <span className="text-slate-400">{t('softphone.callDuration')}</span>
                    <span className="font-mono text-sm font-semibold text-emerald-300">{duration}</span>
                  </div>
                )}
              </div>
            </div>
          );
        })}

        <div className="space-y-2">
          <label className="text-xs text-slate-400">{t('softphone.lineLabel')}</label>
          <select
            value={selectedLineID}
            onChange={(e) => setSelectedLineID(e.target.value)}
            className="w-full rounded-xl bg-slate-950 border border-slate-800 px-3 py-2 text-xs text-slate-100"
          >
            {lines.map((l) => (
              <option key={l.id} value={l.id}>
                #{l.id} {l.name} ({l.msisdn || l.imsi}) — {l.status?.phase}
              </option>
            ))}
          </select>
        </div>

        <input
          value={dialNumber}
          onChange={(e) => setDialNumber(e.target.value)}
          placeholder={t('softphone.numberPlaceholder')}
          className="w-full rounded-xl bg-slate-950 border border-slate-800 px-4 py-3 text-center text-lg font-mono tracking-wider text-white"
        />

        <div className="grid grid-cols-3 gap-2.5">
          {['1', '2', '3', '4', '5', '6', '7', '8', '9', '*', '0', '#'].map((d) => (
            <button
              key={d}
              type="button"
              onClick={() => pressDigit(d)}
              className="py-3 rounded-xl bg-slate-800/80 hover:bg-slate-700 text-base font-mono font-semibold text-slate-100 border border-slate-700/60 transition"
            >
              {d}
            </button>
          ))}
        </div>

        <div className="pt-1">
          {callState === 'idle' ? (
            <button
              onClick={handleDial}
              disabled={!dialNumber.trim() || !selectedLineID}
              className="w-full py-3 rounded-xl bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-white font-semibold text-sm inline-flex items-center justify-center gap-2 transition"
            >
              <Phone className="w-4 h-4" /> {t('softphone.dial')}
            </button>
          ) : (
            <button
              onClick={handleHangup}
              className="w-full py-3 rounded-xl bg-rose-600 hover:bg-rose-500 text-white font-semibold text-sm inline-flex items-center justify-center gap-2 transition"
            >
              <PhoneOff className="w-4 h-4" /> {t('softphone.hangup')}
            </button>
          )}
        </div>

        <div className="text-center text-xs text-slate-400">
          {incomingCall && callState === 'idle' ? t('softphone.ringingInStatus') : statusText}
        </div>
      </div>

      {/* Right Call History */}
      <div className="lg:col-span-7 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 flex flex-col">
        <h3 className="text-base font-semibold text-white mb-4">{t('softphone.history')}</h3>
        <div className="flex-1 overflow-y-auto divide-y divide-slate-800/70">
          {calls.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-500">{t('softphone.noCalls')}</div>
          ) : (
            calls.map((c) => {
              const duration = getCdrDuration(c);
              const showSipInitiated = c.direction === 'out' && c.via === 'sip';
              const showSipAnswered =
                c.direction === 'in' &&
                c.via === 'sip' &&
                (c.status === 'answered' || c.status === 'ended' || !!c.answered_at);
              return (
                <div key={c.id} className="py-3 flex items-center justify-between gap-3 text-xs">
                  <div className="space-y-1 min-w-0">
                    <div className="font-mono text-sm text-slate-100 flex items-center gap-2 flex-wrap">
                      <span>
                        {c.direction === 'in'
                          ? `↙ ${t('softphone.incomingShort')}`
                          : `↗ ${t('softphone.outgoingShort')}`}{' '}
                        {c.peer || t('softphone.unknownNumber')}
                      </span>
                      {showSipInitiated && (
                        <span className="px-2 py-0.5 rounded-full bg-indigo-500/15 border border-indigo-500/35 text-indigo-300 font-sans text-[11px] font-medium">
                          {t('softphone.initiatedBySip')}
                        </span>
                      )}
                      {showSipAnswered && (
                        <span className="px-2 py-0.5 rounded-full bg-indigo-500/15 border border-indigo-500/35 text-indigo-300 font-sans text-[11px] font-medium">
                          {t('softphone.answeredBySip')}
                        </span>
                      )}
                    </div>
                    <div className="text-slate-500 flex items-center gap-2 flex-wrap">
                      <span>
                        {t('softphone.line', { id: c.line_id })} ·{' '}
                        {new Date(c.started_at).toLocaleString()}
                      </span>
                      {duration !== null && (
                        <span className="text-emerald-300/90 font-mono">
                          · {t('softphone.callDuration')} {duration}
                        </span>
                      )}
                    </div>
                  </div>
                  <span
                    className={`px-2.5 py-1 rounded-full border font-medium shrink-0 ${cdrStatusStyle(c.status)}`}
                  >
                    {cdrStatusLabel(c.status)}
                  </span>
                </div>
              );
            })
          )}
        </div>
      </div>
    </div>
  );
};
