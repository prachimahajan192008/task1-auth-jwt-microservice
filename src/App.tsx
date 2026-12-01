import {useCallback, useEffect, useState} from 'react';
import {
  Activity,
  BookOpen,
  KeyRound,
  LogOut,
  Menu,
  ShieldCheck,
  Users,
  X,
} from 'lucide-react';
import {apiRequest} from './api/client';
import {ApiDocsView} from './components/ApiDocsView';
import {AuditLedgerView} from './components/AuditLedgerView';
import {AuthGate} from './components/AuthGate';
import {RbacSimulatorView} from './components/RbacSimulatorView';
import {SessionsView} from './components/SessionsView';
import {TokenInspectorView} from './components/TokenInspectorView';
import {UsersGovernanceView} from './components/UsersGovernanceView';
import type {AuthSession} from './types/auth';

type WorkspaceTab =
  | 'tokens'
  | 'simulator'
  | 'users'
  | 'sessions'
  | 'audit'
  | 'docs';

const NAV_ITEMS: Array<{
  id: WorkspaceTab;
  label: string;
  icon: typeof KeyRound;
}> = [
  {id: 'tokens', label: 'Token & Session', icon: KeyRound},
  {id: 'simulator', label: 'RBAC Simulator', icon: ShieldCheck},
  {id: 'users', label: 'Users & Roles', icon: Users},
  {id: 'sessions', label: 'Refresh Sessions', icon: Activity},
  {id: 'audit', label: 'Audit Ledger', icon: Activity},
  {id: 'docs', label: 'API Reference', icon: BookOpen},
];

export default function App() {
  const [checkingBootstrap, setCheckingBootstrap] = useState(true);
  const [bootstrapRequired, setBootstrapRequired] = useState(false);
  const [session, setSession] = useState<AuthSession | null>(null);
  const [previousRotatedRefreshToken, setPreviousRotatedRefreshToken] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('tokens');
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  const checkBootstrapStatus = useCallback(async () => {
    try {
      const res = await apiRequest<{bootstrapRequired: boolean}>('/api/auth/bootstrap-status');
      setBootstrapRequired(res.data.bootstrapRequired);
    } catch {
      setBootstrapRequired(false);
    } finally {
      setCheckingBootstrap(false);
    }
  }, []);

  useEffect(() => {
    checkBootstrapStatus();
  }, [checkBootstrapStatus]);

  function handleAuthenticated(nextSession: AuthSession) {
    setSession(nextSession);
    setPreviousRotatedRefreshToken(null);
    setBootstrapRequired(false);
    setNotice(null);
    setActiveTab('tokens');
  }

  async function handleRefreshSession() {
    if (!session) return;
    const oldRefreshToken = session.refreshToken;
    const res = await apiRequest<AuthSession>('/api/auth/refresh', {
      method: 'POST',
      body: {refreshToken: oldRefreshToken},
    });
    setPreviousRotatedRefreshToken(oldRefreshToken);
    setSession(res.data);
  }

  async function handleSignOut() {
    if (session) {
      try {
        await apiRequest('/api/auth/logout', {
          method: 'POST',
          body: {refreshToken: session.refreshToken},
        });
      } catch {
        // Clear local memory session regardless of network outcome
      }
    }
    setSession(null);
    setPreviousRotatedRefreshToken(null);
    await checkBootstrapStatus();
  }

  async function handleRevokeAllSessions() {
    if (!session) return;
    try {
      await apiRequest('/api/auth/logout-all', {
        method: 'POST',
        accessToken: session.accessToken,
      });
    } finally {
      setSession(null);
      setPreviousRotatedRefreshToken(null);
      setNotice('All active refresh token families for your account have been revoked.');
      await checkBootstrapStatus();
    }
  }

  function handleSessionInvalidated(reason: string) {
    setSession(null);
    setPreviousRotatedRefreshToken(null);
    setNotice(reason);
    checkBootstrapStatus();
  }

  if (checkingBootstrap) {
    return (
      <div className="min-h-screen bg-slate-50 flex items-center justify-center p-6">
        <div className="w-full max-w-md bg-white border border-slate-200 rounded-lg p-6 space-y-3">
          <div className="h-5 w-36 bg-slate-100 rounded animate-pulse" />
          <div className="h-4 w-full bg-slate-100 rounded animate-pulse" />
          <div className="h-10 w-full bg-slate-100 rounded animate-pulse" />
        </div>
      </div>
    );
  }

  if (!session) {
    return (
      <div>
        {notice && (
          <div className="bg-amber-50 border-b border-amber-200 px-6 py-3 text-sm text-amber-900 text-center">
            {notice}
          </div>
        )}
        <AuthGate
          bootstrapRequired={bootstrapRequired}
          onAuthenticated={handleAuthenticated}
        />
      </div>
    );
  }

  const activeNavLabel = NAV_ITEMS.find((item) => item.id === activeTab)?.label ?? 'Overview';

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex">
      {mobileNavOpen && (
        <div
          className="fixed inset-0 bg-slate-900/40 z-30 lg:hidden"
          onClick={() => setMobileNavOpen(false)}
          aria-hidden="true"
        />
      )}

      <aside
        className={`fixed inset-y-0 left-0 z-40 w-64 bg-white border-r border-slate-200 flex flex-col transition-transform duration-150 lg:static lg:translate-x-0 ${
          mobileNavOpen ? 'translate-x-0' : '-translate-x-full'
        }`}
      >
        <div className="h-16 px-5 border-b border-slate-200 flex items-center justify-between">
          <span className="text-lg font-semibold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
            AuthCore
          </span>
          <button
            type="button"
            onClick={() => setMobileNavOpen(false)}
            aria-label="Close navigation"
            className="lg:hidden p-1.5 text-slate-500 hover:text-slate-900"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        <nav className="flex-1 p-3 space-y-1 overflow-y-auto" aria-label="Workspace navigation">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const isActive = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setActiveTab(item.id);
                  setMobileNavOpen(false);
                }}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                  isActive
                    ? 'bg-blue-50 text-blue-700'
                    : 'text-slate-600 hover:text-slate-900 hover:bg-slate-50'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="p-4 border-t border-slate-200 space-y-3">
          <div className="min-w-0">
            <p className="text-sm font-medium text-slate-900 truncate">{session.user.fullName}</p>
            <p className="text-xs font-mono text-slate-500 truncate">{session.user.email}</p>
            <p className="text-xs font-mono text-blue-700 mt-0.5">role: {session.user.role}</p>
          </div>
          <button
            type="button"
            onClick={handleSignOut}
            className="w-full inline-flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Sign Out</span>
          </button>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="h-16 bg-white border-b border-slate-200 px-6 flex items-center justify-between gap-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation"
              className="lg:hidden p-1.5 -ml-1.5 text-slate-600 hover:text-slate-900"
            >
              <Menu className="w-5 h-5" />
            </button>
            <div className="flex items-center gap-2 text-sm text-slate-500 whitespace-nowrap truncate">
              <span className="font-medium text-slate-900">AuthCore</span>
              <span aria-hidden="true">/</span>
              <span className="text-slate-600">{activeNavLabel}</span>
            </div>
          </div>

          <div className="flex items-center gap-4 shrink-0">
            <span className="hidden sm:inline text-xs font-mono text-slate-600 whitespace-nowrap">
              {session.user.fullName} · {session.user.role}
            </span>
            <button
              type="button"
              onClick={handleSignOut}
              className="px-3.5 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
            >
              Sign Out
            </button>
          </div>
        </header>

        <main className="flex-1 p-6 lg:p-8 max-w-6xl w-full mx-auto">
          {activeTab === 'tokens' && (
            <TokenInspectorView
              session={session}
              previousRotatedRefreshToken={previousRotatedRefreshToken}
              onRefreshSession={handleRefreshSession}
              onRevokeAllSessions={handleRevokeAllSessions}
              onSessionInvalidated={handleSessionInvalidated}
            />
          )}
          {activeTab === 'simulator' && <RbacSimulatorView session={session} />}
          {activeTab === 'users' && (
            <UsersGovernanceView
              session={session}
              onOwnRoleRefreshNeeded={handleRefreshSession}
            />
          )}
          {activeTab === 'sessions' && <SessionsView session={session} />}
          {activeTab === 'audit' && <AuditLedgerView session={session} />}
          {activeTab === 'docs' && <ApiDocsView />}
        </main>
      </div>
    </div>
  );
}
