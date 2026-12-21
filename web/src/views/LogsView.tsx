import React, { useState } from 'react';
import { Check, Copy, Terminal, Trash2 } from 'lucide-react';
import { useGatewayStore } from '../store/useGatewayStore';
import type { LogEntry } from '../types';
import { useT } from '../i18n/useT';

function formatLogEntry(e: LogEntry): string {
  const parts: string[] = [
    new Date(e.ts).toISOString(),
    e.level.toUpperCase(),
  ];
  if (e.module) parts.push(`[${e.module}]`);
  if (e.line_id) parts.push(`line=#${e.line_id}`);
  if (e.imsi) parts.push(`imsi=${e.imsi}`);
  if (e.slot) parts.push(`slot=${e.slot}`);
  parts.push(e.msg);

  const blocks: string[] = [];
  if (e.attrs) {
    for (const [k, v] of Object.entries(e.attrs)) {
      if (k === 'sip' || k === 'raw_sdp' || v.includes('\n')) {
        blocks.push(`--- ${k === 'sip' ? 'SIP Packet' : k} ---\n${v}`);
      } else {
        parts.push(`${k}=${v}`);
      }
    }
  }
  return blocks.length > 0 ? `${parts.join(' ')}\n${blocks.join('\n')}` : parts.join(' ');
}

export const LogsView: React.FC = () => {
  const t = useT();
  const { logs, lines, setLogs } = useGatewayStore();
  const [lineFilter, setLineFilter] = useState('');
  const [moduleFilter, setModuleFilter] = useState('');
  const [levelFilter, setLevelFilter] = useState('');
  const [copied, setCopied] = useState(false);

  const filtered = logs.filter((e) => {
    if (lineFilter && e.line_id !== lineFilter && e.imsi !== lineFilter) return false;
    if (moduleFilter && !(e.module || '').startsWith(moduleFilter)) return false;
    if (levelFilter && e.level !== levelFilter) return false;
    return true;
  });

  const handleCopy = async () => {
    const text = filtered.map(formatLogEntry).join('\n');
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      // Fallback ignored if clipboard permission unavailable
    }
  };

  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/90 flex flex-col h-[calc(100vh-11rem)] min-h-[520px]">
      <div className="p-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Terminal className="w-4 h-4 text-indigo-400" />
          {t('logs.title')}
        </div>
        <div className="flex flex-wrap items-center gap-2 text-xs">
          <select
            value={lineFilter}
            onChange={(e) => setLineFilter(e.target.value)}
            className="rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-slate-200"
          >
            <option value="">{t('logs.allLines')}</option>
            {lines.map((l) => (
              <option key={l.id} value={l.id}>
                #{l.id} {l.name} ({l.imsi})
              </option>
            ))}
          </select>
          <select
            value={moduleFilter}
            onChange={(e) => setModuleFilter(e.target.value)}
            className="rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-slate-200"
          >
            <option value="">{t('logs.allModules')}</option>
            <option value="hal">{t('logs.module.hal')}</option>
            <option value="supervisor">{t('logs.module.supervisor')}</option>
            <option value="epdg">{t('logs.module.epdg')}</option>
            <option value="ims">{t('logs.module.ims')}</option>
            <option value="sms">{t('logs.module.sms')}</option>
            <option value="sip">{t('logs.module.sip')}</option>
          </select>
          <select
            value={levelFilter}
            onChange={(e) => setLevelFilter(e.target.value)}
            className="rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-slate-200"
          >
            <option value="">{t('logs.allLevels')}</option>
            <option value="debug">DEBUG</option>
            <option value="info">INFO</option>
            <option value="warn">WARN</option>
            <option value="error">ERROR</option>
          </select>
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 px-2.5 py-1.5 text-slate-200 transition"
          >
            {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? t('logs.copied') : t('logs.copy')}
          </button>
          <button
            type="button"
            onClick={() => setLogs([])}
            className="inline-flex items-center gap-1 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 px-2.5 py-1.5 text-slate-200 transition"
          >
            <Trash2 className="w-3.5 h-3.5" />
            {t('logs.clear')}
          </button>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto p-3 font-mono text-xs space-y-1 bg-slate-950/80">
        {filtered.map((e) => {
          const inlineAttrs: Array<[string, string]> = [];
          const blockAttrs: Array<[string, string]> = [];
          if (e.attrs) {
            for (const [k, v] of Object.entries(e.attrs)) {
              if (k === 'sip' || k === 'raw_sdp' || v.includes('\n')) {
                blockAttrs.push([k, v]);
              } else {
                inlineAttrs.push([k, v]);
              }
            }
          }
          return (
            <div key={e.seq} className="flex flex-wrap items-baseline gap-x-2 py-0.5 border-b border-slate-900/80">
              <span className="text-slate-500 shrink-0">{new Date(e.ts).toLocaleTimeString()}</span>
              <span
                className={`uppercase font-bold w-11 shrink-0 ${
                  e.level === 'error'
                    ? 'text-rose-400'
                    : e.level === 'warn'
                    ? 'text-amber-300'
                    : e.level === 'debug'
                    ? 'text-sky-400'
                    : 'text-emerald-400'
                }`}
              >
                {e.level}
              </span>
              {e.module && <span className="text-indigo-400">[{e.module}]</span>}
              {e.line_id && <span className="px-1.5 rounded bg-slate-800 text-sky-300">line=#{e.line_id}</span>}
              {e.imsi && <span className="text-slate-400">imsi={e.imsi}</span>}
              {e.slot && <span className="text-slate-500">slot={e.slot}</span>}
              <span className="text-slate-100">{e.msg}</span>
              {inlineAttrs.map(([k, v]) => (
                <span key={k} className="text-slate-400">
                  {k}=<span className="text-slate-300">{v}</span>
                </span>
              ))}
              {blockAttrs.map(([k, v]) => (
                <div key={k} className="w-full mt-1">
                  <div className="text-[10px] uppercase tracking-wider text-slate-500 mb-0.5">
                    {k === 'sip' ? 'SIP Packet' : k}
                  </div>
                  <pre className="w-full mt-1 p-2.5 rounded-lg bg-slate-900/95 border border-slate-800 text-[11px] leading-relaxed text-slate-200 whitespace-pre-wrap break-all overflow-x-auto">
                    {v}
                  </pre>
                </div>
              ))}
            </div>
          );
        })}
      </div>
    </div>
  );
};
