import React, { useEffect, useRef, useState } from 'react';
import { Phone, PhoneCall, PhoneIncoming, PhoneOff, Volume2 } from 'lucide-react';
import { useGatewayStore } from '../store/useGatewayStore';
import { useT } from '../i18n/useT';

export const Softphone: React.FC = () => {
  const t = useT();
  const { lines, calls, incomingCall, setIncomingCall } = useGatewayStore();
  const [selectedLineID, setSelectedLineID] = useState('');
  const [dialNumber, setDialNumber] = useState('');
  const [callState, setCallState] = useState<'idle' | 'dialing' | 'connected'>('idle');
  const [statusText, setStatusText] = useState(() => t('softphone.ready'));

  const wsRef = useRef<WebSocket | null>(null);
  const audioCtxRef = useRef<AudioContext | null>(null);
  const micStreamRef = useRef<MediaStream | null>(null);
  const playTimeRef = useRef<number>(0);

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

  const cleanupAudioAndWS = () => {
    if (micStreamRef.current) {
      micStreamRef.current.getTracks().forEach((t) => t.stop());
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
        const src = ctx.createMediaStreamSource(stream);
        const proc = ctx.createScriptProcessor(256, 1, 1);
        let pcmAcc: number[] = [];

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
        setCallState('connected');
        return;
      }
      try {
        const msg = JSON.parse(ev.data);
        if (msg.event === 'dialing') {
          setCallState('dialing');
          setStatusText(t('softphone.dialing'));
        } else if (msg.event === 'connected') {
          setCallState('connected');
          setStatusText(t('softphone.connected'));
        } else if (msg.event === 'ended' || msg.event === 'error') {
          setCallState('idle');
          setStatusText(msg.error || msg.reason || t('softphone.ended'));
          setIncomingCall(null);
          cleanupAudioAndWS();
        }
      } catch {}
    };
  };

  const handleDial = () => {
    if (!selectedLineID || !dialNumber.trim()) return;
    setCallState('dialing');
    openAudioPipeline((ws) => {
      ws.send(JSON.stringify({ action: 'dial', line_id: selectedLineID, to: dialNumber.trim() }));
    });
  };

  const handleAnswerIncoming = () => {
    if (!incomingCall) return;
    const cid = incomingCall.call_id;
    openAudioPipeline((ws) => {
      ws.send(JSON.stringify({ action: 'answer', call_id: cid }));
      setIncomingCall(null);
    });
  };

  const handleHangup = () => {
    if (wsRef.current && wsRef.current.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ action: 'hangup', call_id: incomingCall?.call_id || '' }));
    }
    setIncomingCall(null);
    setCallState('idle');
    setStatusText(t('softphone.hungUp'));
    cleanupAudioAndWS();
  };

  const pressDigit = (d: string) => {
    setDialNumber((prev) => prev + d);
    if (callState === 'connected' && wsRef.current?.readyState === WebSocket.OPEN) {
      wsRef.current.send(JSON.stringify({ action: 'dtmf', digit: d }));
    }
  };

  return (
    <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
      {/* Left Dialer Pad */}
      <div className="lg:col-span-5 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 space-y-5">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-semibold text-white flex items-center gap-2">
            <PhoneCall className="w-5 h-5 text-emerald-400" />
            {t('softphone.title')}
          </h3>
          <Volume2 className="w-4 h-4 text-slate-400" />
        </div>

        {incomingCall && (
          <div className="p-4 rounded-xl bg-emerald-500/15 border border-emerald-500/40 space-y-3 animate-pulse">
            <div className="flex items-center gap-2 text-emerald-300 text-sm font-semibold">
              <PhoneIncoming className="w-4 h-4" />
              {t('softphone.incoming', { caller: incomingCall.caller, lineId: incomingCall.line_id })}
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

        <div className="text-center text-xs text-slate-400">{statusText}</div>
      </div>

      {/* Right Call History */}
      <div className="lg:col-span-7 rounded-2xl border border-slate-800 bg-slate-900/80 p-6 flex flex-col">
        <h3 className="text-base font-semibold text-white mb-4">{t('softphone.history')}</h3>
        <div className="flex-1 overflow-y-auto divide-y divide-slate-800/70">
          {calls.length === 0 ? (
            <div className="py-12 text-center text-xs text-slate-500">{t('softphone.noCalls')}</div>
          ) : (
            calls.map((c) => (
              <div key={c.id} className="py-3 flex items-center justify-between text-xs">
                <div className="space-y-0.5">
                  <div className="font-mono text-sm text-slate-100">
                    {c.direction === 'in' ? `↙ ${t('softphone.incomingShort')}` : `↗ ${t('softphone.outgoingShort')}`}{' '}
                    {c.peer || t('softphone.unknownNumber')}
                  </div>
                  <div className="text-slate-500">
                    {t('softphone.line', { id: c.line_id })} · {new Date(c.started_at).toLocaleString()}
                  </div>
                </div>
                <span
                  className={`px-2.5 py-1 rounded-full border font-medium ${
                    c.status === 'answered' || c.status === 'ended'
                      ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                      : 'bg-slate-800 text-slate-300 border-slate-700'
                  }`}
                >
                  {c.status}
                </span>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
