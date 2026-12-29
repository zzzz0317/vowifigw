import React, { useState } from 'react';
import {
  AlertTriangle,
  Check,
  Cpu,
  Download,
  Pencil,
  Power,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react';
import { apiFetch, useGatewayStore } from '../store/useGatewayStore';
import { useT } from '../i18n/useT';

const textEncoder = new TextEncoder();

interface EsimProfile {
  iccid: string;
  isdpAid?: string;
  profileState?: string;
  profileNickname?: string | null;
  serviceProviderName?: string | null;
  profileName?: string | null;
  profileClass?: string | null;
}

export const EsimView: React.FC = () => {
  const t = useT();
  const { cards, lines } = useGatewayStore();
  const [selectedReader, setSelectedReader] = useState(cards[0]?.reader_id || '');
  const [ses, setSes] = useState<{ id: string; label: string; aid?: string }[]>([]);
  const [selectedAID, setSelectedAID] = useState('');
  const [profiles, setProfiles] = useState<EsimProfile[]>([]);
  const [activationCode, setActivationCode] = useState('');
  const [msg, setMsg] = useState('');
  const [msgKind, setMsgKind] = useState<'info' | 'ok' | 'err'>('info');
  const [loading, setLoading] = useState(false);

  const [editingICCID, setEditingICCID] = useState<string | null>(null);
  const [nicknameDraft, setNicknameDraft] = useState('');
  const [confirmDeleteICCID, setConfirmDeleteICCID] = useState<string | null>(null);

  const activeReaderId = cards.some((c) => c.reader_id === selectedReader)
    ? selectedReader
    : cards[0]?.reader_id || '';
  const activeCard = cards.find((c) => c.reader_id === activeReaderId);
  const activeBoundLine = lines.find(
    (l) =>
      activeCard?.iccid &&
      l.iccid === activeCard.iccid &&
      l.status?.phase &&
      l.status.phase !== 'STOPPED',
  );

  const nicknameBytes = textEncoder.encode(nicknameDraft.trim()).length;
  const nicknameTooLong = nicknameBytes > 64;

  const setStatus = (text: string, kind: 'info' | 'ok' | 'err' = 'info') => {
    setMsg(text);
    setMsgKind(kind);
  };

  const loadChipAndProfiles = async (
    readerOverride?: string,
    aidOverride?: string,
    preserveMsg = false,
  ) => {
    const r = readerOverride ?? activeReaderId;
    if (!r) return;
    setLoading(true);
    if (!preserveMsg) setStatus('', 'info');
    try {
      const seRes = await apiFetch<{ ses: { id: string; label: string; aid?: string }[] }>(
        `/api/esim/ses?reader_id=${encodeURIComponent(r)}`,
      );
      const nextSes = seRes.ses || [];
      setSes(nextSes);
      const effectiveAID =
        aidOverride !== undefined ? aidOverride : selectedAID || nextSes[0]?.aid || '';
      if (aidOverride === undefined && !selectedAID && nextSes[0]?.aid) {
        setSelectedAID(nextSes[0].aid);
      }
      const card = cards.find((c) => c.reader_id === r);
      const profRes = await apiFetch<{ data: EsimProfile[] }>('/api/esim/exec', {
        method: 'POST',
        body: JSON.stringify({
          reader_id: r,
          reader_name: card?.reader_name || '',
          aid: effectiveAID,
          operation: 'profile_list',
        }),
      });
      setProfiles(Array.isArray(profRes.data) ? profRes.data : []);
    } catch (err: any) {
      setStatus(err.message || t('esim.readError'), 'err');
    } finally {
      setLoading(false);
    }
  };

  const handleReaderChange = (nextReaderId: string) => {
    setSelectedReader(nextReaderId);
    setSes([]);
    setSelectedAID('');
    setProfiles([]);
    setEditingICCID(null);
    setConfirmDeleteICCID(null);
    setStatus('', 'info');
  };

  const handleSEChange = (nextAID: string) => {
    setSelectedAID(nextAID);
    setEditingICCID(null);
    setConfirmDeleteICCID(null);
    void loadChipAndProfiles(activeReaderId, nextAID);
  };

  const execProfileOp = async (
    payload: Record<string, string>,
    pendingText: string,
    successText: string,
    afterSuccess?: () => void,
  ) => {
    if (!activeReaderId) return;
    setLoading(true);
    setStatus(pendingText, 'info');
    try {
      const aid = selectedAID || ses[0]?.aid || '';
      await apiFetch('/api/esim/exec', {
        method: 'POST',
        body: JSON.stringify({
          reader_id: activeReaderId,
          reader_name: activeCard?.reader_name || '',
          aid,
          ...payload,
        }),
      });
      afterSuccess?.();
      setStatus(successText, 'ok');
      await loadChipAndProfiles(activeReaderId, aid, true);
    } catch (err: any) {
      setStatus(err.message || t('esim.readError'), 'err');
      setLoading(false);
    }
  };

  const handleDownload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!activationCode.trim()) return;
    await execProfileOp(
      {
        operation: 'profile_download',
        activation_code: activationCode.trim(),
      },
      t('esim.downloading'),
      t('esim.downloaded'),
      () => setActivationCode(''),
    );
  };

  const handleToggleProfile = (iccid: string, enable: boolean) => {
    setConfirmDeleteICCID(null);
    setEditingICCID(null);
    void execProfileOp(
      {
        operation: enable ? 'profile_enable' : 'profile_disable',
        iccid,
      },
      enable ? t('esim.enabling') : t('esim.disabling'),
      enable ? t('esim.enabledMsg') : t('esim.disabledMsg'),
    );
  };

  const startEditNickname = (p: EsimProfile) => {
    setConfirmDeleteICCID(null);
    setEditingICCID(p.iccid);
    setNicknameDraft(p.profileNickname || '');
  };

  const handleSaveNickname = async (e: React.FormEvent, iccid: string) => {
    e.preventDefault();
    if (nicknameTooLong) {
      setStatus(t('esim.nicknameTooLong', { bytes: nicknameBytes }), 'err');
      return;
    }
    await execProfileOp(
      {
        operation: 'profile_nickname',
        iccid,
        nickname: nicknameDraft.trim(),
      },
      t('esim.savingNickname'),
      t('esim.nicknameSaved'),
      () => {
        setEditingICCID(null);
        setNicknameDraft('');
      },
    );
  };

  const handleConfirmDelete = (iccid: string) => {
    void execProfileOp(
      {
        operation: 'profile_delete',
        iccid,
      },
      t('esim.deleting'),
      t('esim.deletedMsg'),
      () => setConfirmDeleteICCID(null),
    );
  };

  const msgTone =
    msgKind === 'ok'
      ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
      : msgKind === 'err'
        ? 'border-rose-500/40 bg-rose-500/10 text-rose-300'
        : 'border-slate-800 bg-slate-950 text-amber-300';

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-slate-800 bg-slate-900/80 p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-white flex items-center gap-2">
              <Cpu className="w-5 h-5 text-indigo-400" />
              {t('esim.title')}
            </h2>
            <p className="text-xs text-slate-400 mt-0.5">{t('esim.description')}</p>
          </div>
          <div className="flex items-center gap-2">
            <select
              value={activeReaderId}
              onChange={(e) => handleReaderChange(e.target.value)}
              disabled={cards.length === 0 || loading}
              className="rounded-lg bg-slate-950 border border-slate-800 px-3 py-1.5 text-xs text-slate-200 disabled:opacity-50"
            >
              {cards.length === 0 ? (
                <option value="">{t('esim.noReaders')}</option>
              ) : (
                cards.map((c) => (
                  <option key={c.reader_id} value={c.reader_id}>
                    {c.reader_name}
                  </option>
                ))
              )}
            </select>
            {ses.length > 1 && (
              <select
                value={selectedAID}
                onChange={(e) => handleSEChange(e.target.value)}
                disabled={loading}
                className="rounded-lg bg-slate-950 border border-slate-800 px-2.5 py-1.5 text-xs text-indigo-300 disabled:opacity-50"
              >
                {ses.map((s) => (
                  <option key={s.id} value={s.aid || ''}>
                    {s.label} ({s.id})
                  </option>
                ))}
              </select>
            )}
            <button
              onClick={() => void loadChipAndProfiles()}
              disabled={loading || !activeReaderId}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-xs font-medium text-white"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
              {t('esim.read')}
            </button>
          </div>
        </div>

        {activeBoundLine && (
          <div className="flex items-start gap-2 p-3 rounded-lg border border-amber-500/40 bg-amber-500/10 text-xs text-amber-200">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5 text-amber-400" />
            <span>
              {t('esim.activeLineWarning', {
                name: activeBoundLine.name || activeBoundLine.id,
              })}
            </span>
          </div>
        )}

        {msg && <div className={`p-3 rounded-lg border text-xs ${msgTone}`}>{msg}</div>}

        <form onSubmit={handleDownload} className="flex gap-2 pt-2">
          <input
            value={activationCode}
            onChange={(e) => setActivationCode(e.target.value)}
            placeholder={t('esim.activationPlaceholder')}
            className="flex-1 rounded-lg bg-slate-950 border border-slate-800 px-3 py-2 text-xs font-mono text-slate-100"
          />
          <button
            type="submit"
            disabled={loading || !activationCode.trim() || !activeReaderId}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-xs font-medium text-white"
          >
            <Download className="w-3.5 h-3.5" /> {t('esim.download')}
          </button>
        </form>

        {profiles.length === 0 ? (
          <div className="rounded-lg border border-dashed border-slate-800 bg-slate-950/50 p-6 text-center text-xs text-slate-400">
            {t('esim.emptyProfiles')}
          </div>
        ) : (
          <div className="divide-y divide-slate-800 pt-2">
            {profiles.map((p, idx) => {
              const isEnabled = p.profileState === 'enabled';
              const isEditing = editingICCID === p.iccid;
              const isConfirmingDelete = confirmDeleteICCID === p.iccid;
              const fallbackName =
                p.serviceProviderName || p.profileName || '';
              const primaryTitle =
                p.profileNickname || p.profileName || p.serviceProviderName || t('esim.profileLabel');
              const secondaryCarrier =
                p.profileNickname && fallbackName && fallbackName !== p.profileNickname
                  ? fallbackName
                  : !p.profileNickname &&
                      p.profileName &&
                      p.serviceProviderName &&
                      p.serviceProviderName !== p.profileName
                    ? p.serviceProviderName
                    : '';

              return (
                <div key={p.iccid || idx} className="py-3 space-y-2.5 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-slate-100">{primaryTitle}</span>
                        {secondaryCarrier && (
                          <span className="text-slate-400 font-normal">({secondaryCarrier})</span>
                        )}
                        <span
                          className={`px-2 py-0.5 text-[11px] rounded-full border ${
                            isEnabled
                              ? 'bg-emerald-500/10 text-emerald-400 border-emerald-500/30'
                              : 'bg-slate-800 text-slate-300 border-slate-700'
                          }`}
                        >
                          {isEnabled ? t('esim.stateEnabled') : t('esim.stateDisabled')}
                        </span>
                      </div>
                      <div className="font-mono text-slate-400">ICCID: {p.iccid}</div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => handleToggleProfile(p.iccid, !isEnabled)}
                        disabled={loading || !p.iccid}
                        className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg text-xs font-medium disabled:opacity-40 ${
                          isEnabled
                            ? 'bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700'
                            : 'bg-emerald-600 hover:bg-emerald-500 text-white'
                        }`}
                      >
                        <Power className="w-3.5 h-3.5" />
                        {isEnabled ? t('esim.disable') : t('esim.enable')}
                      </button>

                      <button
                        type="button"
                        onClick={() => (isEditing ? setEditingICCID(null) : startEditNickname(p))}
                        disabled={loading || !p.iccid}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 disabled:opacity-40"
                      >
                        <Pencil className="w-3.5 h-3.5" />
                        {t('esim.editNickname')}
                      </button>

                      {isConfirmingDelete ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() => handleConfirmDelete(p.iccid)}
                            disabled={loading || isEnabled}
                            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-rose-600 hover:bg-rose-500 text-white font-medium disabled:opacity-40"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                            {t('esim.confirmDelete')}
                          </button>
                          <button
                            type="button"
                            onClick={() => setConfirmDeleteICCID(null)}
                            disabled={loading}
                            className="inline-flex items-center gap-1 px-2 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300"
                          >
                            <X className="w-3.5 h-3.5" />
                            {t('common.cancel')}
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => {
                            setEditingICCID(null);
                            setConfirmDeleteICCID(p.iccid);
                          }}
                          disabled={loading || isEnabled || !p.iccid}
                          title={isEnabled ? t('esim.deleteDisabledHint') : t('esim.delete')}
                          className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-rose-950/60 border border-slate-700 hover:border-rose-500/40 text-slate-300 hover:text-rose-300 disabled:opacity-30 disabled:cursor-not-allowed"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                          {t('esim.delete')}
                        </button>
                      )}
                    </div>
                  </div>

                  {isEditing && (
                    <form
                      onSubmit={(e) => void handleSaveNickname(e, p.iccid)}
                      className="flex flex-wrap items-center gap-2 pt-1 pl-0.5"
                    >
                      <input
                        value={nicknameDraft}
                        onChange={(e) => setNicknameDraft(e.target.value)}
                        placeholder={t('esim.nicknamePlaceholder')}
                        autoFocus
                        className={`flex-1 min-w-[220px] rounded-lg bg-slate-950 border px-3 py-1.5 text-xs text-slate-100 ${
                          nicknameTooLong ? 'border-rose-500/70' : 'border-slate-700'
                        }`}
                      />
                      <span
                        className={`font-mono text-[11px] ${
                          nicknameTooLong ? 'text-rose-400' : 'text-slate-400'
                        }`}
                      >
                        {nicknameBytes}/64 B
                      </span>
                      <button
                        type="submit"
                        disabled={loading || nicknameTooLong}
                        className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-white font-medium"
                      >
                        <Check className="w-3.5 h-3.5" />
                        {t('common.save')}
                      </button>
                      <button
                        type="button"
                        onClick={() => setEditingICCID(null)}
                        disabled={loading}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300"
                      >
                        <X className="w-3.5 h-3.5" />
                        {t('common.cancel')}
                      </button>
                    </form>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
};
