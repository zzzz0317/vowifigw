import { create } from 'zustand';
import type {
  ActiveCall,
  CallRecord,
  GlobalSMTPSummary,
  GlobalTelegramSummary,
  LineConfig,
  LineStatus,
  LogEntry,
  MessageRecord,
  SIMIdentity,
  SOCKS5Config,
  ThreadSummary,
} from '../types';
import { DEFAULT_LANGUAGE, normalizeLanguage, translate, type Language } from '../i18n/translations';

export type TabKey = 'overview' | 'messages' | 'softphone' | 'esim' | 'logs' | 'settings';
export type AuthStatus = 'checking' | 'authenticated' | 'unauthenticated';

interface IncomingCallAlert {
  call_id: string;
  line_id: string;
  caller: string;
}

interface GatewayState {
  authStatus: AuthStatus;
  authUsername: string;
  showInitialPasswordHint: boolean;
  loginSubmitting: boolean;
  loginError: string;
  activeTab: TabKey;
  wsConnected: boolean;
  cards: SIMIdentity[];
  lines: LineConfig[];
  threads: ThreadSummary[];
  logs: LogEntry[];
  incomingCall: IncomingCallAlert | null;
  lastSMSSeq: number;
  lastSMSEvent: MessageRecord | null;
  calls: CallRecord[];
  activeCalls: ActiveCall[];
  defaultUserAgent: string;
  globalSocks5: SOCKS5Config;
  globalTelegram: GlobalTelegramSummary;
  globalSMTP: GlobalSMTPSummary;
  language: Language;

  setActiveTab: (t: TabKey) => void;
  setWSConnected: (ok: boolean) => void;
  setCards: (c: SIMIdentity[]) => void;
  setLines: (l: LineConfig[]) => void;
  applyLineStatus: (st: LineStatus) => void;
  appendLog: (entry: LogEntry) => void;
  setLogs: (entries: LogEntry[]) => void;
  setThreads: (t: ThreadSummary[]) => void;
  markThreadReadLocal: (lineID: string, peer: string) => void;
  refreshThreads: () => Promise<void>;
  notifySMSEvent: (rec: MessageRecord) => void;
  setIncomingCall: (c: IncomingCallAlert | null) => void;
  setCalls: (c: CallRecord[]) => void;
  upsertCall: (c: CallRecord) => void;
  applyActiveCalls: (list: ActiveCall[]) => void;
  setDefaultUserAgent: (ua: string) => void;
  setGlobalSocks5: (cfg: SOCKS5Config) => void;
  setGlobalTelegram: (cfg: GlobalTelegramSummary) => void;
  setGlobalSMTP: (cfg: GlobalSMTPSummary) => void;
  setLanguage: (language: Language) => void;

  checkSession: () => Promise<void>;
  login: (username: string, password: string) => Promise<boolean>;
  logout: () => Promise<void>;
  changeCredentials: (currentPassword: string, username: string, newPassword: string) => Promise<void>;
  refreshAll: () => Promise<void>;
}

let csrfToken = '';
let threadsReqSeq = 0;
let wsStarted = false;
let wsConn: WebSocket | null = null;
let wsReconnectTimer: number | null = null;

export async function apiFetch<T = any>(path: string, init?: RequestInit): Promise<T> {
  const method = (init?.method || 'GET').toUpperCase();
  const headers = new Headers(init?.headers);
  if (!headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (!['GET', 'HEAD', 'OPTIONS'].includes(method) && csrfToken) {
    headers.set('X-CSRF-Token', csrfToken);
  }
  const res = await fetch(path, {
    ...init,
    credentials: 'same-origin',
    headers,
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && path !== '/api/auth/login' && path !== '/api/auth/session') {
    handleUnauthorized();
  }
  if (!res.ok) {
    throw new Error(data?.error || `HTTP ${res.status}`);
  }
  return data as T;
}

function resetAuthenticatedData() {
  return {
    wsConnected: false,
    cards: [],
    lines: [],
    threads: [],
    logs: [],
    incomingCall: null,
    lastSMSEvent: null,
    calls: [],
    activeCalls: [],
  };
}

function handleUnauthorized(showInitialPasswordHint?: boolean) {
  csrfToken = '';
  stopRealtimeWebSocket();
  const hasHint = typeof showInitialPasswordHint === 'boolean';
  useGatewayStore.setState({
    authStatus: 'unauthenticated',
    authUsername: '',
    showInitialPasswordHint: hasHint ? showInitialPasswordHint : false,
    loginSubmitting: false,
    loginError: '',
    ...resetAuthenticatedData(),
  });
  if (!hasHint) {
    void fetch('/api/auth/session', { credentials: 'same-origin' })
      .then((res) => res.json().catch(() => ({})))
      .then((data) => {
        if (
          typeof data?.show_initial_password_hint === 'boolean' &&
          useGatewayStore.getState().authStatus === 'unauthenticated'
        ) {
          useGatewayStore.setState({
            showInitialPasswordHint: data.show_initial_password_hint,
          });
        }
      })
      .catch(() => {});
  }
}

export const useGatewayStore = create<GatewayState>((set, get) => ({
  authStatus: 'checking',
  authUsername: '',
  showInitialPasswordHint: false,
  loginSubmitting: false,
  loginError: '',
  activeTab: 'overview',
  wsConnected: false,
  cards: [],
  lines: [],
  threads: [],
  logs: [],
  incomingCall: null,
  lastSMSSeq: 0,
  lastSMSEvent: null,
  calls: [],
  activeCalls: [],
  defaultUserAgent: 'iOS/26.6 iPhone',
  globalSocks5: { enabled: false, address: '', ip_family: 'prefer_ipv4' },
  globalTelegram: { enabled: false, has_token: false, chat_id: '', disconnect_alert: true },
  globalSMTP: { enabled: false, host: '', to: '', disconnect_alert: true },
  language: DEFAULT_LANGUAGE,

  setActiveTab: (activeTab) => set({ activeTab }),
  setWSConnected: (wsConnected) => set({ wsConnected }),
  setCards: (cards) => set({ cards }),
  setLines: (lines) => set({ lines }),

  applyLineStatus: (st) =>
    set((state) => {
      const idx = state.lines.findIndex((l) => l.id === st.line_id);
      if (idx < 0) return state;
      const next = [...state.lines];
      next[idx] = {
        ...next[idx],
        msisdn: st.msisdn || next[idx].msisdn,
        usb_port_path: st.usb_port_path || next[idx].usb_port_path,
        status: st,
      };
      return { lines: next };
    }),

  appendLog: (entry) =>
    set((state) => {
      const next =
        state.logs.length >= 1500
          ? [...state.logs.slice(state.logs.length - 1499), entry]
          : [...state.logs, entry];
      return { logs: next };
    }),

  setLogs: (logs) => set({ logs }),
  setThreads: (threads) => set({ threads }),

  markThreadReadLocal: (lineID, peer) =>
    set((state) => {
      let changed = false;
      const next = state.threads.map((th) => {
        if (th.line_id === lineID && th.peer === peer && th.unread_count > 0) {
          changed = true;
          return { ...th, unread_count: 0 };
        }
        return th;
      });
      if (!changed) return state;
      threadsReqSeq++;
      return { threads: next };
    }),

  refreshThreads: async () => {
    const seq = ++threadsReqSeq;
    try {
      const d = await apiFetch<{ threads: ThreadSummary[] }>('/api/messages/threads');
      if (seq === threadsReqSeq) {
        set({ threads: d.threads || [] });
      }
    } catch {
      // ignore transient fetch errors
    }
  },

  notifySMSEvent: (rec) => {
    set((state) => ({ lastSMSSeq: state.lastSMSSeq + 1, lastSMSEvent: rec }));
    void get().refreshThreads();
  },

  setIncomingCall: (incomingCall) => set({ incomingCall }),
  setCalls: (calls) => set({ calls }),
  upsertCall: (call) =>
    set((state) => {
      const idx = state.calls.findIndex((c) => c.id === call.id);
      if (idx < 0) {
        return { calls: [call, ...state.calls] };
      }
      const next = [...state.calls];
      next[idx] = call;
      return { calls: next };
    }),
  applyActiveCalls: (list) =>
    set((state) => {
      const now = Date.now();
      const prevById = new Map(state.activeCalls.map((c) => [c.call_id, c]));
      const next: ActiveCall[] = (list || []).map((c) => {
        const prev = prevById.get(c.call_id);
        let client_anchor_ms: number | undefined;
        if (c.state === 'connected') {
          if (prev && prev.state === 'connected' && prev.client_anchor_ms !== undefined) {
            client_anchor_ms = prev.client_anchor_ms;
          } else {
            client_anchor_ms = now - Math.max(0, c.elapsed_ms ?? 0);
          }
        }
        return { ...c, client_anchor_ms };
      });

      const ringingIn = next.find((c) => c.direction === 'in' && c.state === 'ringing');
      let incomingCall = state.incomingCall;
      if (incomingCall) {
        const stillRinging = next.some(
          (c) =>
            c.call_id === incomingCall!.call_id &&
            c.direction === 'in' &&
            c.state === 'ringing',
        );
        if (!stillRinging) {
          incomingCall = ringingIn
            ? { call_id: ringingIn.call_id, line_id: ringingIn.line_id, caller: ringingIn.peer }
            : null;
        }
      } else if (ringingIn) {
        incomingCall = {
          call_id: ringingIn.call_id,
          line_id: ringingIn.line_id,
          caller: ringingIn.peer,
        };
      }
      return { activeCalls: next, incomingCall };
    }),
  setDefaultUserAgent: (defaultUserAgent) => set({ defaultUserAgent }),
  setGlobalSocks5: (globalSocks5) => set({ globalSocks5 }),
  setGlobalTelegram: (globalTelegram) => set({ globalTelegram }),
  setGlobalSMTP: (globalSMTP) => set({ globalSMTP }),
  setLanguage: (language) => set({ language }),

  checkSession: async () => {
    try {
      const res = await fetch('/api/auth/session', { credentials: 'same-origin' });
      const data = await res.json().catch(() => ({}));
      const showInitialPasswordHint = Boolean(data.show_initial_password_hint);
      if (data.language) {
        set({ language: normalizeLanguage(data.language) });
      }
      if (data.authenticated) {
        csrfToken = data.csrf_token || '';
        set({
          authStatus: 'authenticated',
          authUsername: data.username || '',
          showInitialPasswordHint,
        });
      } else {
        csrfToken = '';
        set({
          authStatus: 'unauthenticated',
          authUsername: '',
          showInitialPasswordHint,
        });
      }
    } catch {
      csrfToken = '';
      set({
        authStatus: 'unauthenticated',
        authUsername: '',
        showInitialPasswordHint: false,
      });
    }
  },

  login: async (username, password) => {
    set({ loginSubmitting: true, loginError: '' });
    try {
      const res = await fetch('/api/auth/login', {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ username, password }),
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        set({
          loginSubmitting: false,
          loginError:
            data?.error ||
            translate(get().language, 'login.failed', { status: res.status }),
        });
        return false;
      }
      csrfToken = data.csrf_token || '';
      set({
        authStatus: 'authenticated',
        authUsername: data.username || username,
        loginSubmitting: false,
        loginError: '',
        language: data.language ? normalizeLanguage(data.language) : get().language,
        ...resetAuthenticatedData(),
      });
      return true;
    } catch {
      set({
        loginSubmitting: false,
        loginError: translate(get().language, 'login.unreachable'),
      });
      return false;
    }
  },

  logout: async () => {
    let showHint: boolean | undefined;
    try {
      const data = await apiFetch<{ ok: boolean; show_initial_password_hint?: boolean }>(
        '/api/auth/logout',
        { method: 'POST' },
      );
      if (typeof data?.show_initial_password_hint === 'boolean') {
        showHint = data.show_initial_password_hint;
      }
    } catch {
      // The local UI still clears its authenticated state below.
    }
    handleUnauthorized(showHint);
  },

  changeCredentials: async (currentPassword, username, newPassword) => {
    const data = await apiFetch<{ ok: boolean; username: string }>('/api/auth/credentials', {
      method: 'POST',
      body: JSON.stringify({
        current_password: currentPassword,
        username,
        new_password: newPassword,
      }),
    });
    set({ authUsername: data.username || username });
  },

  refreshAll: async () => {
    const threadsSeq = ++threadsReqSeq;
    const [rData, lData, tData, logData, cData, sData] = await Promise.all([
      apiFetch<{ cards: SIMIdentity[] }>('/api/readers').catch(() => ({ cards: [] })),
      apiFetch<{ lines: LineConfig[] }>('/api/lines').catch(() => ({ lines: [] })),
      apiFetch<{ threads: ThreadSummary[] }>('/api/messages/threads').catch(() => ({ threads: [] })),
      apiFetch<{ logs: LogEntry[] }>('/api/logs?limit=400').catch(() => ({ logs: [] })),
      apiFetch<{ calls: CallRecord[]; active_calls?: ActiveCall[] }>('/api/calls?limit=100').catch(() => ({
        calls: [],
        active_calls: undefined,
      })),
      apiFetch<{
        settings?: {
          language?: string;
          sip?: { default_user_agent?: string };
          epdg?: { socks5?: SOCKS5Config };
          notifications?: {
            telegram?: Partial<GlobalTelegramSummary>;
            smtp?: Partial<GlobalSMTPSummary>;
          };
        };
      }>('/api/settings').catch(() => ({
        settings: undefined,
      })),
    ]);
    set({
      cards: rData.cards || [],
      lines: lData.lines || [],
      threads: threadsSeq === threadsReqSeq ? (tData.threads || []) : get().threads,
      logs: logData.logs || [],
      calls: cData.calls || [],
      defaultUserAgent: sData.settings?.sip?.default_user_agent || get().defaultUserAgent,
      globalSocks5: sData.settings?.epdg?.socks5 || get().globalSocks5,
      globalTelegram: sData.settings?.notifications?.telegram
        ? {
            enabled: Boolean(sData.settings.notifications.telegram.enabled),
            has_token: Boolean(sData.settings.notifications.telegram.has_token),
            chat_id: String(sData.settings.notifications.telegram.chat_id || ''),
            disconnect_alert:
              typeof sData.settings.notifications.telegram.disconnect_alert === 'boolean'
                ? sData.settings.notifications.telegram.disconnect_alert
                : true,
          }
        : get().globalTelegram,
      globalSMTP: sData.settings?.notifications?.smtp
        ? {
            enabled: Boolean(sData.settings.notifications.smtp.enabled),
            host: String(sData.settings.notifications.smtp.host || ''),
            to: String(sData.settings.notifications.smtp.to || ''),
            disconnect_alert:
              typeof sData.settings.notifications.smtp.disconnect_alert === 'boolean'
                ? sData.settings.notifications.smtp.disconnect_alert
                : true,
          }
        : get().globalSMTP,
      language: sData.settings?.language
        ? normalizeLanguage(sData.settings.language)
        : get().language,
    });
    if (Array.isArray(cData.active_calls)) {
      get().applyActiveCalls(cData.active_calls);
    }
    if (threadsSeq !== threadsReqSeq) {
      void get().refreshThreads();
    }
  },
}));

// Singleton resilient WebSocket connector (zero blind polling!)
export function startRealtimeWebSocket() {
  if (wsStarted || useGatewayStore.getState().authStatus !== 'authenticated') return;
  wsStarted = true;

  const connect = () => {
    if (!wsStarted) return;
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:';
    const ws = new WebSocket(`${proto}//${window.location.host}/ws`);
    wsConn = ws;
    const store = useGatewayStore.getState();

    ws.onopen = () => {
      useGatewayStore.getState().setWSConnected(true);
      useGatewayStore.getState().refreshAll();
    };

    ws.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data);
        const s = useGatewayStore.getState();
        switch (msg.type) {
          case 'init':
            if (msg.cards) s.setCards(msg.cards);
            if (Array.isArray(msg.active_calls)) s.applyActiveCalls(msg.active_calls);
            break;
          case 'active_calls':
            s.applyActiveCalls(msg.active_calls || []);
            break;
          case 'hal_event':
            if (msg.cards) s.setCards(msg.cards);
            break;
          case 'line_status':
            if (msg.status) s.applyLineStatus(msg.status);
            break;
          case 'sms':
            if (msg.message) s.notifySMSEvent(msg.message);
            break;
          case 'sms_read':
            if (msg.line_id && msg.peer) {
              s.markThreadReadLocal(msg.line_id, msg.peer);
              void s.refreshThreads();
            }
            break;
          case 'incoming_call':
            s.setIncomingCall({
              call_id: msg.call_id,
              line_id: msg.line_id,
              caller: msg.caller,
            });
            s.setActiveTab('softphone');
            break;
          case 'call':
            if (msg.call) s.upsertCall(msg.call);
            apiFetch<{ calls: CallRecord[] }>('/api/calls?limit=100')
              .then((d) => s.setCalls(d.calls || []))
              .catch(() => {});
            break;
          case 'log':
            if (msg.entry) s.appendLog(msg.entry);
            break;
        }
      } catch {
        // ignore malformed frames
      }
    };

    ws.onclose = () => {
      if (wsConn === ws) wsConn = null;
      store.setWSConnected(false);
      if (!wsStarted) return;
      void fetch('/api/auth/session', { credentials: 'same-origin' })
        .then((res) => res.json().catch(() => ({})))
        .then((data) => {
          if (!data?.authenticated) {
            handleUnauthorized(
              typeof data?.show_initial_password_hint === 'boolean'
                ? data.show_initial_password_hint
                : undefined,
            );
            return;
          }
          if (wsStarted) {
            wsReconnectTimer = window.setTimeout(connect, 2000);
          }
        })
        .catch(() => {
          if (wsStarted) {
            wsReconnectTimer = window.setTimeout(connect, 2000);
          }
        });
    };
    ws.onerror = () => {
      ws.close();
    };
  };

  connect();
}

export function stopRealtimeWebSocket() {
  wsStarted = false;
  if (wsReconnectTimer !== null) {
    window.clearTimeout(wsReconnectTimer);
    wsReconnectTimer = null;
  }
  if (wsConn) {
    const ws = wsConn;
    wsConn = null;
    ws.onclose = null;
    ws.onerror = null;
    ws.close();
  }
  useGatewayStore.getState().setWSConnected(false);
}
