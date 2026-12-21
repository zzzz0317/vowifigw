import React, { useEffect, useState } from 'react';
import { KeyRound, ShieldCheck, X } from 'lucide-react';
import { useGatewayStore } from '../store/useGatewayStore';
import { useT } from '../i18n/useT';

interface CredentialsModalProps {
  open: boolean;
  onClose: () => void;
  onSuccess: (message: string) => void;
}

export const CredentialsModal: React.FC<CredentialsModalProps> = ({ open, onClose, onSuccess }) => {
  const t = useT();
  const authUsername = useGatewayStore((s) => s.authUsername);
  const changeCredentials = useGatewayStore((s) => s.changeCredentials);

  const [currentPassword, setCurrentPassword] = useState('');
  const [username, setUsername] = useState(authUsername);
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!open) return;
    setCurrentPassword('');
    setUsername(authUsername);
    setNewPassword('');
    setConfirmPassword('');
    setError('');
    setSubmitting(false);
  }, [open, authUsername]);

  useEffect(() => {
    if (!open) return;
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape' && !submitting) {
        onClose();
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    return () => window.removeEventListener('keydown', handleKeyDown);
  }, [open, submitting, onClose]);

  if (!open) return null;

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError('');

    const trimmedUsername = username.trim();
    if (!trimmedUsername || /\s/.test(trimmedUsername) || [...trimmedUsername].length > 64) {
      setError(t('credentials.err.invalidUsername'));
      return;
    }
    if (trimmedUsername === authUsername && !newPassword) {
      setError(t('credentials.err.unchanged'));
      return;
    }
    if (newPassword) {
      if ([...newPassword].length < 12) {
        setError(t('credentials.err.tooShort'));
        return;
      }
      if ([...newPassword].length > 256) {
        setError(t('credentials.err.tooLong'));
        return;
      }
      if (newPassword !== confirmPassword) {
        setError(t('credentials.err.mismatch'));
        return;
      }
      if (newPassword === currentPassword) {
        setError(t('credentials.err.sameAsCurrent'));
        return;
      }
    }

    setSubmitting(true);
    try {
      await changeCredentials(currentPassword, trimmedUsername, newPassword);
      const message =
        trimmedUsername !== authUsername && newPassword
          ? t('credentials.msg.updatedBoth')
          : trimmedUsername !== authUsername
            ? t('credentials.msg.updatedUsername')
            : t('credentials.msg.updatedPassword');
      onSuccess(message);
      onClose();
    } catch (err: any) {
      setError(err?.message || t('credentials.err.updateFailed'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 backdrop-blur-sm px-4"
      role="dialog"
      aria-modal="true"
      aria-labelledby="credentials-modal-title"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !submitting) {
          onClose();
        }
      }}
    >
      <div className="w-full max-w-lg max-h-[90vh] overflow-y-auto rounded-2xl border border-slate-700 bg-slate-900 shadow-2xl shadow-black/50">
        <div className="flex items-start justify-between gap-4 border-b border-slate-800 px-6 py-5">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center">
              <KeyRound className="w-5 h-5 text-indigo-400" />
            </div>
            <div>
              <h2 id="credentials-modal-title" className="text-base font-semibold text-white">
                {t('credentials.title')}
              </h2>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {t('credentials.currentUser', { username: authUsername })}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            disabled={submitting}
            className="p-1.5 rounded-lg text-slate-400 hover:text-slate-100 hover:bg-slate-800 disabled:opacity-50"
            aria-label={t('credentials.close')}
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <form onSubmit={handleSubmit} className="p-6 space-y-4">
          <div className="rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-[11px] leading-relaxed text-amber-200 flex gap-2">
            <ShieldCheck className="w-4 h-4 mt-0.5 shrink-0" />
            <span>{t('credentials.warning')}</span>
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300" htmlFor="credential-current-password">
              {t('credentials.currentPassword')}
            </label>
            <input
              id="credential-current-password"
              type="password"
              value={currentPassword}
              onChange={(e) => setCurrentPassword(e.target.value)}
              autoComplete="current-password"
              required
              autoFocus
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-indigo-500"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300" htmlFor="credential-username">
              {t('credentials.newUsername')}
            </label>
            <input
              id="credential-username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
              maxLength={64}
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-indigo-500"
            />
            <p className="text-[11px] text-slate-500">{t('credentials.usernameHelp')}</p>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300" htmlFor="credential-new-password">
                {t('credentials.newPassword')}
              </label>
              <input
                id="credential-new-password"
                type="password"
                value={newPassword}
                onChange={(e) => {
                  setNewPassword(e.target.value);
                  if (!e.target.value) setConfirmPassword('');
                }}
                autoComplete="new-password"
                minLength={newPassword ? 12 : undefined}
                maxLength={256}
                placeholder={t('credentials.newPasswordPlaceholder')}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-indigo-500"
              />
            </div>
            <div className="space-y-1.5">
              <label className="text-xs font-medium text-slate-300" htmlFor="credential-confirm-password">
                {t('credentials.confirmPassword')}
              </label>
              <input
                id="credential-confirm-password"
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                autoComplete="new-password"
                required={!!newPassword}
                maxLength={256}
                placeholder={t('credentials.confirmPlaceholder')}
                className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-indigo-500"
              />
            </div>
          </div>
          <p className="text-[11px] text-slate-500">{t('credentials.passwordHelp')}</p>

          {error && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {error}
            </div>
          )}

          <div className="flex justify-end gap-2 pt-2">
            <button
              type="button"
              onClick={onClose}
              disabled={submitting}
              className="px-4 py-2 rounded-lg bg-slate-800 text-xs font-medium text-slate-200 hover:bg-slate-700 disabled:opacity-50"
            >
              {t('credentials.cancel')}
            </button>
            <button
              type="submit"
              disabled={submitting}
              className="inline-flex items-center gap-1.5 px-5 py-2 rounded-lg bg-indigo-600 text-xs font-semibold text-white hover:bg-indigo-500 disabled:opacity-60"
            >
              <KeyRound className="w-3.5 h-3.5" />
              {submitting ? t('credentials.saving') : t('credentials.save')}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};
