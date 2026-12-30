import React, { useState } from 'react';
import { ExternalLink, Github, LockKeyhole, LogIn, Radio } from 'lucide-react';
import { useGatewayStore } from '../store/useGatewayStore';
import { useT } from '../i18n/useT';
import { Brand, PROJECT_URL } from '../components/Brand';

export const LoginView: React.FC = () => {
  const t = useT();
  const login = useGatewayStore((s) => s.login);
  const loginSubmitting = useGatewayStore((s) => s.loginSubmitting);
  const loginError = useGatewayStore((s) => s.loginError);
  const showInitialPasswordHint = useGatewayStore((s) => s.showInitialPasswordHint);
  const [username, setUsername] = useState('admin');
  const [password, setPassword] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    await login(username, password);
  };

  return (
    <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-100 px-4">
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900/70 shadow-2xl shadow-black/30 p-7">
        <div className="flex items-center gap-3 mb-6">
          <div className="w-11 h-11 rounded-xl bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center">
            <Radio className="w-5 h-5 text-indigo-400" />
          </div>
          <div>
            <h1 className="text-xl"><Brand className="text-xl" /></h1>
            <p className="text-xs text-slate-400">{t('login.subtitle')}</p>
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300" htmlFor="login-username">
              {t('login.username')}
            </label>
            <input
              id="login-username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              autoComplete="username"
              required
              autoFocus
              className="w-full rounded-lg bg-slate-950 border border-slate-800 px-3 py-2.5 text-sm text-slate-100 outline-none focus:border-indigo-500"
            />
          </div>

          <div className="space-y-1.5">
            <label className="text-xs font-medium text-slate-300" htmlFor="login-password">
              {t('login.password')}
            </label>
            <div className="relative">
              <LockKeyhole className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                id="login-password"
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                required
                className="w-full rounded-lg bg-slate-950 border border-slate-800 pl-9 pr-3 py-2.5 text-sm text-slate-100 outline-none focus:border-indigo-500"
              />
            </div>
          </div>

          {loginError && (
            <div className="rounded-lg border border-rose-500/30 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              {loginError}
            </div>
          )}

          <button
            type="submit"
            disabled={loginSubmitting}
            className="w-full inline-flex items-center justify-center gap-2 rounded-lg bg-indigo-600 px-4 py-2.5 text-sm font-semibold text-white hover:bg-indigo-500 disabled:opacity-60 disabled:cursor-not-allowed transition"
          >
            <LogIn className="w-4 h-4" />
            {loginSubmitting ? t('login.submitting') : t('login.submit')}
          </button>
        </form>

        {showInitialPasswordHint && (
          <p className="mt-5 text-[11px] leading-relaxed text-slate-500">
            {t('login.hintBefore')}
            <code className="mx-1 text-slate-400">VOWIFIGW_ADMIN_PASSWORD</code>
            {t('login.hintAfter')}
          </p>
        )}

        <div className="mt-5 pt-4 border-t border-slate-800/80 flex items-center justify-center">
          <a
            href={PROJECT_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-indigo-300 transition"
          >
            <Github className="w-3.5 h-3.5" />
            <span>github.com/zzzz0317/vowifigw</span>
            <ExternalLink className="w-3 h-3 opacity-70" />
          </a>
        </div>
      </div>
    </div>
  );
};
