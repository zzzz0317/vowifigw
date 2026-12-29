import React, { useEffect, useState } from 'react';
import { Check, CheckCheck, Clock, MessageSquarePlus, Send, AlertCircle } from 'lucide-react';
import { apiFetch, useGatewayStore } from '../store/useGatewayStore';
import type { MessageRecord } from '../types';
import { useT } from '../i18n/useT';

export const Messages: React.FC = () => {
  const t = useT();
  const { lines, threads, lastSMSSeq, refreshAll, markThreadReadLocal, refreshThreads } = useGatewayStore();
  const [filterLineID, setFilterLineID] = useState<string>('');
  const [selectedLineID, setSelectedLineID] = useState<string>('');
  const [selectedPeer, setSelectedPeer] = useState<string>('');
  const [readTrigger, setReadTrigger] = useState(0);
  const [messages, setMessages] = useState<MessageRecord[]>([]);
  const [newPeerInput, setNewPeerInput] = useState('');
  const [composeText, setComposeText] = useState('');
  const [sending, setSending] = useState(false);
  const [sendErr, setSendErr] = useState('');

  useEffect(() => {
    if (!selectedLineID && lines.length > 0) {
      setSelectedLineID(lines[0].id);
    }
  }, [lines, selectedLineID]);

  useEffect(() => {
    if (!selectedLineID || !selectedPeer) return;
    let cancelled = false;
    markThreadReadLocal(selectedLineID, selectedPeer);
    apiFetch<{ messages: MessageRecord[]; marked_read?: number }>(
      `/api/lines/${selectedLineID}/messages?peer=${encodeURIComponent(selectedPeer)}`
    )
      .then((d) => {
        if (cancelled) return;
        setMessages(d.messages || []);
        markThreadReadLocal(selectedLineID, selectedPeer);
        if ((d.marked_read ?? 0) > 0) {
          void refreshThreads();
        }
      })
      .catch(() => {
        if (!cancelled) {
          void refreshThreads();
        }
      });
    return () => {
      cancelled = true;
    };
  }, [selectedLineID, selectedPeer, lastSMSSeq, readTrigger, markThreadReadLocal, refreshThreads]);

  const visibleThreads = threads.filter((t) => !filterLineID || t.line_id === filterLineID);

  const handleSend = async (e: React.FormEvent) => {
    e.preventDefault();
    const targetPeer = selectedPeer || newPeerInput.trim();
    if (!selectedLineID || !targetPeer || !composeText.trim()) return;
    setSending(true);
    setSendErr('');
    try {
      await apiFetch(`/api/lines/${selectedLineID}/sms/send`, {
        method: 'POST',
        body: JSON.stringify({ to: targetPeer, body: composeText }),
      });
      setComposeText('');
      if (!selectedPeer) {
        setSelectedPeer(targetPeer);
        setNewPeerInput('');
      }
      await refreshAll();
      const d = await apiFetch<{ messages: MessageRecord[] }>(
        `/api/lines/${selectedLineID}/messages?peer=${encodeURIComponent(targetPeer)}`
      );
      setMessages(d.messages || []);
    } catch (err: any) {
      setSendErr(err.message || t('messages.sendFailed'));
    } finally {
      setSending(false);
    }
  };

  const renderStatusIcon = (m: MessageRecord) => {
    if (m.direction === 'in') return null;
    switch (m.status) {
      case 'delivered':
        return (
          <span className="inline-flex items-center gap-0.5 text-emerald-300" title={t('messages.deliveredTitle')}>
            <CheckCheck className="w-3.5 h-3.5" /> {t('messages.delivered')}
          </span>
        );
      case 'sent':
        return (
          <span className="inline-flex items-center gap-0.5 text-sky-300" title={t('messages.sentTitle')}>
            <Check className="w-3.5 h-3.5" /> {t('messages.sent')}
          </span>
        );
      case 'failed':
        return (
          <span className="inline-flex items-center gap-0.5 text-rose-300" title={m.error}>
            <AlertCircle className="w-3.5 h-3.5" /> {t('messages.failed')} {m.error ? `(${m.error})` : ''}
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-0.5 text-slate-300">
            <Clock className="w-3 h-3" /> {t('messages.sendingStatus')}
          </span>
        );
    }
  };

  return (
    <div className="grid grid-cols-1 md:grid-cols-12 gap-4 h-[calc(100vh-11rem)] min-h-[540px]">
      {/* Left Sidebar: Multi-SIM Thread List */}
      <div className="md:col-span-4 rounded-xl border border-slate-800 bg-slate-900/80 flex flex-col overflow-hidden">
        <div className="p-3 border-b border-slate-800 space-y-2">
          <div className="flex items-center justify-between">
            <span className="text-sm font-semibold text-white">{t('messages.threads')}</span>
            <button
              onClick={() => setSelectedPeer('')}
              className="inline-flex items-center gap-1 px-2.5 py-1 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs text-white"
            >
              <MessageSquarePlus className="w-3.5 h-3.5" /> {t('messages.new')}
            </button>
          </div>
          <select
            value={filterLineID}
            onChange={(e) => setFilterLineID(e.target.value)}
            className="w-full rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-xs text-slate-200"
          >
            <option value="">{t('messages.allLines', { count: threads.length })}</option>
            {lines.map((l) => (
              <option key={l.id} value={l.id}>
                #{l.id} {l.name} ({l.msisdn || l.imsi})
              </option>
            ))}
          </select>
        </div>

        <div className="flex-1 overflow-y-auto divide-y divide-slate-800/60">
          {visibleThreads.length === 0 ? (
            <div className="p-6 text-center text-xs text-slate-500">{t('messages.noThreads')}</div>
          ) : (
            visibleThreads.map((t) => {
              const lineObj = lines.find((l) => l.id === t.line_id);
              const active = selectedLineID === t.line_id && selectedPeer === t.peer;
              return (
                <button
                  key={`${t.line_id}-${t.peer}`}
                  onClick={() => {
                    const alreadySelected = selectedLineID === t.line_id && selectedPeer === t.peer;
                    setSelectedLineID(t.line_id);
                    setSelectedPeer(t.peer);
                    if (t.unread_count > 0) {
                      markThreadReadLocal(t.line_id, t.peer);
                      if (alreadySelected) {
                        setReadTrigger((n) => n + 1);
                      }
                    }
                  }}
                  className={`w-full text-left p-3 hover:bg-slate-800/60 transition space-y-1 ${
                    active ? 'bg-indigo-600/15 border-l-2 border-indigo-500' : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-sm font-medium text-slate-100 truncate">{t.peer}</span>
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-slate-800 text-indigo-300 shrink-0">
                      {lineObj?.name || `SIM #${t.line_id}`}
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <p className="text-xs text-slate-400 truncate">{t.last_body}</p>
                    {t.unread_count > 0 && (
                      <span className="px-1.5 py-0.5 text-[10px] font-bold rounded-full bg-indigo-500 text-white">
                        {t.unread_count}
                      </span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>
      </div>

      {/* Right Pane: Conversation & Long-SMS Composer */}
      <div className="md:col-span-8 rounded-xl border border-slate-800 bg-slate-900/80 flex flex-col overflow-hidden">
        <div className="p-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 bg-slate-900">
          {selectedPeer ? (
            <div>
              <div className="text-sm font-semibold text-white font-mono">{selectedPeer}</div>
              <div className="text-[11px] text-slate-400">
                {t('messages.autoSplice')}
              </div>
            </div>
          ) : (
            <div className="flex items-center gap-2 w-full sm:w-auto flex-1">
              <select
                value={selectedLineID}
                onChange={(e) => setSelectedLineID(e.target.value)}
                className="rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-xs text-slate-200"
              >
                {lines.map((l) => (
                  <option key={l.id} value={l.id}>
                    {t('messages.sendCard', { id: l.id, name: l.name, number: l.msisdn || l.imsi })}
                  </option>
                ))}
              </select>
              <input
                value={newPeerInput}
                onChange={(e) => setNewPeerInput(e.target.value)}
                placeholder={t('messages.recipientPlaceholder')}
                className="flex-1 rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs font-mono text-slate-100"
              />
            </div>
          )}
        </div>

        <div className="flex-1 overflow-y-auto p-4 space-y-3">
          {selectedPeer && messages.length === 0 && (
            <div className="text-center text-xs text-slate-500 py-12">{t('messages.noMessages')}</div>
          )}
          {messages.map((m) => {
            const isOut = m.direction === 'out';
            return (
              <div key={m.id} className={`flex ${isOut ? 'justify-end' : 'justify-start'}`}>
                <div
                  className={`max-w-[78%] rounded-2xl px-4 py-2.5 text-sm space-y-1 ${
                    isOut
                      ? 'bg-indigo-600 text-white rounded-br-sm'
                      : 'bg-slate-800 text-slate-100 rounded-bl-sm border border-slate-700/70'
                  }`}
                >
                  <div className="whitespace-pre-wrap break-words leading-relaxed">{m.body}</div>
                  <div className="flex items-center justify-end gap-2 text-[10px] opacity-80 pt-0.5">
                    {m.parts_total > 1 && <span>({t('messages.parts', { count: m.parts_total })})</span>}
                    <span>{new Date(m.created_at).toLocaleTimeString()}</span>
                    {renderStatusIcon(m)}
                  </div>
                </div>
              </div>
            );
          })}
        </div>

        {sendErr && (
          <div className="mx-4 mb-2 px-3 py-1.5 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">
            {sendErr}
          </div>
        )}

        <form onSubmit={handleSend} className="p-3 border-t border-slate-800 flex items-end gap-2 bg-slate-950/50">
          <textarea
            rows={2}
            value={composeText}
            onChange={(e) => setComposeText(e.target.value)}
            placeholder={t('messages.composePlaceholder')}
            className="flex-1 rounded-xl bg-slate-900 border border-slate-800 px-3 py-2 text-sm text-slate-100 resize-none focus:outline-none focus:border-indigo-500"
          />
          <button
            type="submit"
            disabled={sending || !composeText.trim() || (!selectedPeer && !newPeerInput.trim())}
            className="px-4 py-2.5 rounded-xl bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-white text-xs font-medium inline-flex items-center gap-1.5 transition"
          >
            <Send className="w-4 h-4" />
            {sending ? t('messages.sending') : t('messages.send')}
          </button>
        </form>
      </div>
    </div>
  );
};
