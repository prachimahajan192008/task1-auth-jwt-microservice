import {useCallback, useEffect, useState} from 'react';
import {AlertCircle, Ban, RefreshCw, ShieldAlert} from 'lucide-react';
import {apiRequest, MicroserviceError} from '../api/client';
import type {AuthSession, RefreshSessionRow} from '../types/auth';

interface SessionsViewProps {
  session: AuthSession;
}

export function SessionsView({session}: SessionsViewProps) {
  const [sessions, setSessions] = useState<RefreshSessionRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [forbiddenMsg, setForbiddenMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [filter, setFilter] = useState<'all' | 'active' | 'revoked'>('all');

  const canRevoke = session.user.permissions.includes('sessions:revoke');

  const loadSessions = useCallback(async () => {
    setLoading(true);
    setForbiddenMsg(null);
    setErrorMsg(null);
    try {
      const res = await apiRequest<{sessions: RefreshSessionRow[]}>('/api/sessions', {
        accessToken: session.accessToken,
      });
      setSessions(res.data.sessions);
    } catch (err) {
      if (err instanceof MicroserviceError && err.status === 403) {
        setForbiddenMsg(err.message);
      } else {
        setErrorMsg(err instanceof Error ? err.message : 'Unable to fetch sessions.');
      }
    } finally {
      setLoading(false);
    }
  }, [session.accessToken]);

  useEffect(() => {
    loadSessions();
  }, [loadSessions]);

  async function handleRevoke(id: string) {
    setErrorMsg(null);
    try {
      await apiRequest(`/api/sessions/${id}/revoke`, {
        method: 'POST',
        accessToken: session.accessToken,
      });
      await loadSessions();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to revoke token family.');
    }
  }

  const visibleSessions = sessions.filter((row) => {
    if (filter === 'active') return row.revoked_at === null;
    if (filter === 'revoked') return row.revoked_at !== null;
    return true;
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Refresh Token Sessions</h1>
          <p className="text-sm text-slate-600 mt-1">
            Monitor stateful SHA-256 refresh token families and immediately revoke compromised sessions.
          </p>
        </div>

        <button
          type="button"
          onClick={loadSessions}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
        >
          <RefreshCw className="w-4 h-4" />
          <span>Refresh List</span>
        </button>
      </div>

      {errorMsg && (
        <div role="alert" className="p-3.5 bg-red-50 border border-red-200 rounded-md flex items-center gap-2.5 text-sm text-red-800">
          <AlertCircle className="w-4 h-4 text-red-700 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {loading ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-3">
          <div className="h-5 w-40 bg-slate-100 rounded animate-pulse" />
          <div className="h-10 w-full bg-slate-100 rounded animate-pulse" />
          <div className="h-10 w-full bg-slate-100 rounded animate-pulse" />
        </div>
      ) : forbiddenMsg ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-2">
          <div className="flex items-center gap-2 text-red-700 font-semibold text-sm">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>HTTP 403 Forbidden · Session Ledger Restricted</span>
          </div>
          <p className="text-sm text-slate-600">{forbiddenMsg}</p>
        </div>
      ) : (
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-900">
              Token Families ({visibleSessions.length})
            </h2>

            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              {(['all', 'active', 'revoked'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setFilter(tab)}
                  className={`px-3 py-1 text-xs font-medium rounded transition-colors capitalize ${
                    filter === tab
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>
          </div>

          {visibleSessions.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No refresh token sessions match the current filter.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                    <th className="py-2.5 px-5">Subject</th>
                    <th className="py-2.5 px-4">Family / Token ID</th>
                    <th className="py-2.5 px-4">State</th>
                    <th className="py-2.5 px-4">Issued</th>
                    <th className="py-2.5 px-4">Expires</th>
                    <th className="py-2.5 px-5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-sm">
                  {visibleSessions.map((row) => {
                    const isRevoked = row.revoked_at !== null;
                    const isCurrent = row.id === session.refreshTokenId;
                    return (
                      <tr key={row.id} className="hover:bg-slate-50/70">
                        <td className="py-3 px-5">
                          <div className="font-medium text-slate-900">
                            {row.user_full_name}
                            {isCurrent ? ' (Current)' : ''}
                          </div>
                          <div className="text-xs font-mono text-slate-500">
                            {row.user_email} · {row.user_role}
                          </div>
                        </td>
                        <td className="py-3 px-4 font-mono text-xs text-slate-700">
                          <div>fam: {row.family_id.slice(0, 8)}</div>
                          <div className="text-slate-500">id: {row.id.slice(0, 8)}</div>
                        </td>
                        <td className="py-3 px-4">
                          <span
                            className={`text-xs font-medium ${
                              isRevoked ? 'text-red-700' : 'text-emerald-700'
                            }`}
                          >
                            {isRevoked
                              ? row.replaced_by_id
                                ? 'Rotated'
                                : 'Revoked'
                              : 'Active'}
                          </span>
                        </td>
                        <td className="py-3 px-4 font-mono text-xs tabular-nums text-slate-500">
                          {new Date(row.created_at).toLocaleString()}
                        </td>
                        <td className="py-3 px-4 font-mono text-xs tabular-nums text-slate-500">
                          {new Date(row.expires_at).toLocaleString()}
                        </td>
                        <td className="py-3 px-5 text-right">
                          {!isRevoked && canRevoke ? (
                            <button
                              type="button"
                              onClick={() => handleRevoke(row.id)}
                              className="inline-flex items-center gap-1 text-xs font-medium text-red-700 hover:text-red-800"
                            >
                              <Ban className="w-3.5 h-3.5" />
                              <span>Revoke</span>
                            </button>
                          ) : (
                            <span className="text-xs text-slate-400">—</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
