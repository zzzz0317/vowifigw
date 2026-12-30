import React, { useEffect } from 'react';
import {
  Cpu,
  ExternalLink,
  Github,
  LayoutDashboard,
  LogOut,
  MessageSquare,
  Phone,
  Radio,
  Settings,
  Terminal,
} from 'lucide-react';
import {
  startRealtimeWebSocket,
  stopRealtimeWebSocket,
  TabKey,
  useGatewayStore,
} from './store/useGatewayStore';
import { LoginView } from './views/LoginView';
import { Overview } from './views/Overview';
import { Messages } from './views/Messages';
import { Softphone } from './views/Softphone';
import { EsimView } from './views/EsimView';
import { LogsView } from './views/LogsView';
import { SettingsView } from './views/SettingsView';
import { useT } from './i18n/useT';
import { Brand, PROJECT_URL } from './components/Brand';

export const App: React.FC = () => {
  const t = useT();
  const {
    activeTab,
    setActiveTab,
    wsConnected,
    lines,
    threads,
    authStatus,
    language,
    checkSession,
    logout,
  } = useGatewayStore();

  useEffect(() => {
    void checkSession();
  }, []);

  useEffect(() => {
    document.documentElement.lang = language;
    document.title = t('app.documentTitle');
  }, [language, t]);

  useEffect(() => {
    if (authStatus === 'authenticated') {
      startRealtimeWebSocket();
      void useGatewayStore.getState().refreshAll();
    } else {
      stopRealtimeWebSocket();
    }
  }, [authStatus]);

  const onlineCount = lines.filter((l) => l.status?.phase === 'OK').length;
  const unreadTotal = threads.reduce((acc, t) => acc + (t.unread_count || 0), 0);

  const navItems: { key: TabKey; label: string; icon: React.ReactNode; badge?: number }[] = [
    { key: 'overview', label: t('nav.overview'), icon: <LayoutDashboard className="w-4 h-4" /> },
    { key: 'messages', label: t('nav.messages'), icon: <MessageSquare className="w-4 h-4" />, badge: unreadTotal },
    { key: 'softphone', label: t('nav.softphone'), icon: <Phone className="w-4 h-4" /> },
    { key: 'esim', label: t('nav.esim'), icon: <Cpu className="w-4 h-4" /> },
    { key: 'logs', label: t('nav.logs'), icon: <Terminal className="w-4 h-4" /> },
    { key: 'settings', label: t('nav.settings'), icon: <Settings className="w-4 h-4" /> },
  ];

  if (authStatus === 'checking') {
    return (
      <div className="min-h-screen flex items-center justify-center bg-slate-950 text-slate-400 text-sm">
        {t('app.checkingSession')}
      </div>
    );
  }

  if (authStatus === 'unauthenticated') {
    return <LoginView />;
  }

  return (
    <div className="min-h-screen flex flex-col bg-slate-950 text-slate-100">
      {/* Top Header */}
      <header className="sticky top-0 z-40 border-b border-slate-800/80 bg-slate-950/85 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <div className="w-9 h-9 rounded-xl bg-indigo-600/20 border border-indigo-500/40 flex items-center justify-center">
              <Radio className="w-5 h-5 text-indigo-400" />
            </div>
            <div>
              <Brand className="text-base" />
              <div className="text-[11px] text-slate-400 hidden sm:block">
                {t('app.tagline')}
              </div>
            </div>
          </div>

          <nav className="flex items-center gap-1 overflow-x-auto">
            {navItems.map((item) => (
              <button
                key={item.key}
                onClick={() => setActiveTab(item.key)}
                className={`relative inline-flex items-center gap-1.5 px-3 py-2 rounded-xl text-xs font-medium transition whitespace-nowrap ${
                  activeTab === item.key
                    ? 'bg-indigo-600 text-white shadow-md shadow-indigo-600/20'
                    : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900'
                }`}
              >
                {item.icon}
                <span>{item.label}</span>
                {!!item.badge && item.badge > 0 && (
                  <span className="ml-0.5 px-1.5 py-0.2 rounded-full bg-rose-500 text-white text-[10px] font-bold">
                    {item.badge}
                  </span>
                )}
              </button>
            ))}
          </nav>

          <div className="flex items-center gap-2 text-xs">
            <span className="hidden md:inline-flex px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800 text-slate-300">
              {t('app.onlineCards')} <strong className="text-emerald-400">{onlineCount}</strong>/{lines.length}
            </span>
            <span
              className={`hidden sm:inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full border ${
                wsConnected
                  ? 'bg-emerald-500/10 border-emerald-500/30 text-emerald-400'
                  : 'bg-rose-500/10 border-rose-500/30 text-rose-400'
              }`}
            >
              <span className={`w-2 h-2 rounded-full ${wsConnected ? 'bg-emerald-400 animate-pulse' : 'bg-rose-400'}`} />
              {wsConnected ? t('app.wsLive') : t('app.wsReconnecting')}
            </span>
            <a
              href={PROJECT_URL}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center justify-center p-1.5 rounded-full bg-slate-900 border border-slate-800 text-slate-300 hover:border-indigo-500/40 hover:text-indigo-300 transition"
              title={t('app.projectLink')}
              aria-label={t('app.projectLink')}
            >
              <Github className="w-3.5 h-3.5" />
            </a>
            <button
              type="button"
              onClick={() => void logout()}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900 border border-slate-800 text-slate-300 hover:border-rose-500/40 hover:text-rose-300 transition"
              title={t('app.logoutTitle')}
            >
              <LogOut className="w-3.5 h-3.5" />
              {t('app.logout')}
            </button>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6">
        {activeTab === 'overview' && <Overview />}
        {activeTab === 'messages' && <Messages />}
        {activeTab === 'softphone' && <Softphone />}
        {activeTab === 'esim' && <EsimView />}
        {activeTab === 'logs' && <LogsView />}
        {activeTab === 'settings' && <SettingsView />}
      </main>

      {/* Footer */}
      <footer className="border-t border-slate-800/60 py-3 px-4">
        <div className="max-w-7xl mx-auto flex items-center justify-center gap-2 text-[11px] text-slate-500">
          <Brand className="text-xs opacity-80" />
          <span>·</span>
          <a
            href={PROJECT_URL}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex items-center gap-1 hover:text-indigo-300 transition"
          >
            <Github className="w-3.5 h-3.5" />
            <span>github.com/zzzz0317/vowifigw</span>
            <ExternalLink className="w-3 h-3 opacity-70" />
          </a>
        </div>
      </footer>
    </div>
  );
};
