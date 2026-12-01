import {useCallback, useEffect, useState} from 'react';
import {AlertCircle, CheckCircle2, RefreshCw, ShieldAlert, XCircle} from 'lucide-react';
import {apiRequest, MicroserviceError} from '../api/client';
import type {AuditLogRow, AuditOutcome, AuthSession} from '../types/auth';

interface AuditLedgerViewProps {
  session: AuthSession;
}

export function AuditLedgerView({session}: AuditLedgerViewProps) {
  const [logs, setLogs] = useState<AuditLogRow[]>([]);
  const [loading, setLoading] = useState(true);
  const [forbiddenMsg, setForbiddenMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [outcome, setOutcome] = useState<'all' | AuditOutcome>('all');
  const [search, setSearch] = useState('');

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setForbiddenMsg(null);
    setErrorMsg(null);
    try {
      const params = new URLSearchParams();
      if (outcome !== 'all') params.set('outcome', outcome);
      if (search.trim()) params.set('search', search.trim());
      params.set('limit', '100');

      const res = await apiRequest<{logs: AuditLogRow[]}>(
        `/api/audit-logs?${params.toString()}`,
        {accessToken: session.accessToken}
      );
      setLogs(res.data.logs);
    } catch (err) {
      if (err instanceof MicroserviceError && err.status === 403) {
        setForbiddenMsg(err.message);
      } else {
        setErrorMsg(err instanceof Error ? err.message : 'Unable to load audit logs.');
      }
    } finally {
      setLoading(false);
    }
  }, [outcome, search, session.accessToken]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Security Audit Ledger</h1>
          <p className="text-sm text-slate-600 mt-1">
            Immutable SQLite record of authentication events, token rotations, role mutations, and RBAC denials.
          </p>
        </div>

        <button
          type="button"
          onClick={loadLogs}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
        >
          <RefreshCw className="w-4 h-4" />
          <span>Refresh</span>
        </button>
      </div>

      {errorMsg && (
        <div role="alert" className="p-3.5 bg-red-50 border border-red-200 rounded-md flex items-center gap-2.5 text-sm text-red-800">
          <AlertCircle className="w-4 h-4 text-red-700 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {forbiddenMsg ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-2">
          <div className="flex items-center gap-2 text-red-700 font-semibold text-sm">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>HTTP 403 Forbidden · Audit Ledger Restricted</span>
          </div>
          <p className="text-sm text-slate-600">{forbiddenMsg}</p>
        </div>
      ) : (
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-col md:flex-row md:items-center md:justify-between gap-3">
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md w-fit">
              {(['all', 'success', 'denied', 'failure'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setOutcome(tab)}
                  className={`px-3 py-1 text-xs font-medium rounded transition-colors capitalize ${
                    outcome === tab
                      ? 'bg-white text-slate-900 shadow-xs'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {tab}
                </button>
              ))}
            </div>

            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Search email, action, or endpoint..."
              className="w-full md:w-72 h-8 px-3 text-xs border border-slate-300 rounded-md"
            />
          </div>

          {loading ? (
            <div className="p-6 space-y-3">
              <div className="h-10 w-full bg-slate-100 rounded animate-pulse" />
              <div className="h-10 w-full bg-slate-100 rounded animate-pulse" />
              <div className="h-10 w-full bg-slate-100 rounded animate-pulse" />
            </div>
          ) : logs.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No audit records match your current query.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                    <th className="py-2.5 px-5">Timestamp</th>
                    <th className="py-2.5 px-4">Action</th>
                    <th className="py-2.5 px-4">Actor</th>
                    <th className="py-2.5 px-4">Outcome</th>
                    <th className="py-2.5 px-5">Endpoint &amp; Context</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-200 text-xs">
                  {logs.map((row) => (
                    <tr key={row.id} className="hover:bg-slate-50/70">
                      <td className="py-3 px-5 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                        {new Date(row.created_at).toLocaleString()}
                      </td>
                      <td className="py-3 px-4 font-mono font-medium text-slate-900 whitespace-nowrap">
                        {row.action}
                      </td>
                      <td className="py-3 px-4 text-slate-700">
                        <div className="font-mono">{row.actor_email ?? 'anonymous'}</div>
                        {row.actor_role && (
                          <div className="text-slate-500 font-mono">role: {row.actor_role}</div>
                        )}
                      </td>
                      <td className="py-3 px-4 whitespace-nowrap">
                        {row.outcome === 'success' && (
                          <span className="inline-flex items-center gap-1 font-medium text-emerald-700">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            <span>Success</span>
                          </span>
                        )}
                        {row.outcome === 'denied' && (
                          <span className="inline-flex items-center gap-1 font-medium text-amber-700">
                            <ShieldAlert className="w-3.5 h-3.5" />
                            <span>Denied</span>
                          </span>
                        )}
                        {row.outcome === 'failure' && (
                          <span className="inline-flex items-center gap-1 font-medium text-red-700">
                            <XCircle className="w-3.5 h-3.5" />
                            <span>Failure</span>
                          </span>
                        )}
                      </td>
                      <td className="py-3 px-5 font-mono text-slate-600">
                        <div>
                          {row.http_method ?? ''} {row.http_path ?? ''}
                        </div>
                        {row.details_json && (
                          <div className="text-slate-500 truncate max-w-md" title={row.details_json}>
                            {row.details_json}
                          </div>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
