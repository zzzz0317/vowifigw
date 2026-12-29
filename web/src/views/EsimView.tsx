import React, { useState } from 'react';
import { Cpu, Download, RefreshCw } from 'lucide-react';
import { apiFetch, useGatewayStore } from '../store/useGatewayStore';
import { useT } from '../i18n/useT';

export const EsimView: React.FC = () => {
  const t = useT();
  const { cards } = useGatewayStore();
  const [selectedReader, setSelectedReader] = useState(cards[0]?.reader_id || '');
  const [ses, setSes] = useState<{ id: string; label: string; aid?: string }[]>([]);
  const [selectedAID, setSelectedAID] = useState('');
  const [profiles, setProfiles] = useState<any[]>([]);
  const [activationCode, setActivationCode] = useState('');
  const [msg, setMsg] = useState('');
  const [loading, setLoading] = useState(false);

  const loadChipAndProfiles = async () => {
    const r = selectedReader || cards[0]?.reader_id;
    if (!r) return;
    setLoading(true);
    setMsg('');
    try {
      const seRes = await apiFetch<{ ses: any[] }>(`/api/esim/ses?reader_id=${encodeURIComponent(r)}`);
      setSes(seRes.ses || []);
      const aid = selectedAID || seRes.ses?.[0]?.aid || '';
      const card = cards.find((c) => c.reader_id === r);
      const profRes = await apiFetch<{ data: any[] }>('/api/esim/exec', {
        method: 'POST',
        body: JSON.stringify({
          reader_id: r,
          reader_name: card?.reader_name || '',
          aid,
          operation: 'profile_list',
        }),
      });
      setProfiles(Array.isArray(profRes.data) ? profRes.data : []);
    } catch (err: any) {
      setMsg(err.message || t('esim.readError'));
    } finally {
      setLoading(false);
    }
  };

  const handleDownload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activationCode.trim()) return;
    setLoading(true);
    setMsg(t('esim.downloading'));
    try {
      const r = selectedReader || cards[0]?.reader_id || '';
      const card = cards.find((c) => c.reader_id === r);
      await apiFetch('/api/esim/exec', {
        method: 'POST',
        body: JSON.stringify({
          reader_id: r,
          reader_name: card?.reader_name || '',
          aid: selectedAID,
          operation: 'profile_download',
          activation_code: activationCode.trim(),
        }),
      });
      setActivationCode('');
      setMsg(t('esim.downloaded'));
      await loadChipAndProfiles();
    } catch (err: any) {
      setMsg(err.message);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Cpu className="w-5 h-5 text-indigo-400" />
              {t('esim.title')}
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">
              {t('esim.description')}
            </p>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={selectedReader}
              onChange={(e) => setSelectedReader(e.target.value)}
              className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs text-slate-200"
            >
              {cards.map((c) => (
                <option key={c.reader_id} value={c.reader_id}>
                  {c.reader_name}
                </option>
              ))}
            </select>
            {ses.length > 1 && (
              <select
                value={selectedAID}
                onChange={(e) => setSelectedAID(e.target.value)}
                className="rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-xs text-indigo-300"
              >
                {ses.map((s) => (
                  <option key={s.id} value={s.aid || ''}>
                    {s.label} ({s.id})
                  </option>
                ))}
              </select>
            )}
            <button
              onClick={loadChipAndProfiles}
              disabled={loading}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-medium text-white"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              {t('esim.read')}
            </button>
          </div>
        </div>

        {msg && (
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-amber-300">{msg}</div>
        )}

        <form onSubmit={handleDownload} className="flex gap-2 pt-2">
          <input
            value={activationCode}
            onChange={(e) => setActivationCode(e.target.value)}
            placeholder={t('esim.activationPlaceholder')}
            className="flex-1 rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-xs font-mono text-slate-100"
          />
          <button
            type="submit"
            disabled={loading || !activationCode.trim()}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-xs font-medium text-white"
          >
            <Download className="w-3.5 h-3.5" /> {t('esim.download')}
          </button>
        </form>

        {profiles.length > 0 && (
          <div className="divide-y divide-slate-800 pt-2">
            {profiles.map((p, idx) => (
              <div key={p.iccid || idx} className="py-3 flex items-center justify-between text-xs">
                <div>
                  <div className="font-semibold text-slate-100">
                    {p.profileNickname || p.profileName || p.serviceProviderName || t('esim.profileLabel')}
                  </div>
                  <div className="font-mono text-slate-400">ICCID: {p.iccid}</div>
                </div>
                <span className="px-2.5 py-1 rounded-full bg-slate-800 text-slate-200 border border-slate-700">
                  {p.profileState}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
