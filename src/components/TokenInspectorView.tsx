import {useEffect, useState} from 'react';
import {Check, Copy, Eye, EyeOff, RefreshCw, ShieldAlert, ShieldCheck} from 'lucide-react';
import {apiInspect, apiRequest, MicroserviceError} from '../api/client';
import type {AuthSession} from '../types/auth';

interface TokenInspectorViewProps {
  session: AuthSession;
  previousRotatedRefreshToken: string | null;
  onRefreshSession: () => Promise<void>;
  onRevokeAllSessions: () => Promise<void>;
  onSessionInvalidated: (reason: string) => void;
}

export function TokenInspectorView({
  session,
  previousRotatedRefreshToken,
  onRefreshSession,
  onRevokeAllSessions,
  onSessionInvalidated,
}: TokenInspectorViewProps) {
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [revealRawToken, setRevealRawToken] = useState(false);
  const [copied, setCopied] = useState(false);
  const [rotating, setRotating] = useState(false);
  const [verifying, setVerifying] = useState(false);
  const [verifyResult, setVerifyResult] = useState<{
    status: number;
    durationMs: number;
    body: unknown;
  } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    const timer = setInterval(() => setNowMs(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  const expMs = session.claims.exp * 1000;
  const remainingSec = Math.max(0, Math.floor((expMs - nowMs) / 1000));
  const mins = Math.floor(remainingSec / 60);
  const secs = remainingSec % 60;
  const countdownFormatted = `${String(mins).padStart(2, '0')}:${String(secs).padStart(2, '0')}`;

  async function handleCopyToken() {
    await navigator.clipboard.writeText(session.accessToken);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  }

  async function handleRotate() {
    setActionError(null);
    setRotating(true);
    try {
      await onRefreshSession();
    } catch (err) {
      setActionError(err instanceof Error ? err.message : 'Failed to rotate refresh token.');
    } finally {
      setRotating(false);
    }
  }

  async function handleVerifyMe() {
    setActionError(null);
    setVerifying(true);
    try {
      const res = await apiRequest('/api/auth/me', {
        method: 'GET',
        accessToken: session.accessToken,
      });
      setVerifyResult({
        status: res.status,
        durationMs: res.durationMs,
        body: res.data,
      });
    } catch (err) {
      if (err instanceof MicroserviceError) {
        setVerifyResult({
          status: err.status,
          durationMs: 0,
          body: err.payload,
        });
      }
    } finally {
      setVerifying(false);
    }
  }

  async function handleSimulateReplay() {
    if (!previousRotatedRefreshToken) return;
    setActionError(null);
    const res = await apiInspect('/api/auth/refresh', {
      method: 'POST',
      body: {refreshToken: previousRotatedRefreshToken},
    });
    if (res.status === 401) {
      onSessionInvalidated(
        'Token reuse detected (HTTP 401): replaying an old rotated refresh token automatically revoked the entire session family.'
      );
    }
  }

  const maskedToken = `${session.accessToken.slice(0, 26)}...${session.accessToken.slice(-18)}`;

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Token &amp; Session Inspector</h1>
          <p className="text-sm text-slate-600 mt-1">
            Inspect active in-memory HS256 claims, rotate SHA-256 refresh families, and verify live subject status.
          </p>
        </div>
        <div className="flex items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={handleRotate}
            disabled={rotating}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-60 transition-colors whitespace-nowrap shrink-0"
          >
            <RefreshCw className={`w-4 h-4 ${rotating ? 'animate-spin' : ''}`} />
            <span>{rotating ? 'Rotating...' : 'Rotate Refresh Token'}</span>
          </button>
          <button
            type="button"
            onClick={onRevokeAllSessions}
            className="px-4 py-2 text-sm font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
          >
            Revoke All Sessions
          </button>
        </div>
      </div>

      {actionError && (
        <div role="alert" className="p-3.5 bg-red-50 border border-red-200 rounded-md text-sm text-red-800">
          {actionError}
        </div>
      )}

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <p className="text-xs font-medium text-slate-500">Assigned Role</p>
          <p className="text-lg font-semibold text-slate-900 mt-1 font-mono">{session.user.role}</p>
          <p className="text-xs text-slate-500 mt-1">Account status: {session.user.status}</p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <p className="text-xs font-medium text-slate-500">Access TTL Remaining</p>
          <p className="text-lg font-semibold text-slate-900 mt-1 font-mono tabular-nums">
            {countdownFormatted}
          </p>
          <p className="text-xs text-slate-500 mt-1">Expires {new Date(session.expiresAt).toLocaleTimeString()}</p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <p className="text-xs font-medium text-slate-500">Active Permissions</p>
          <p className="text-lg font-semibold text-slate-900 mt-1 font-mono tabular-nums">
            {session.user.permissions.length}
          </p>
          <p className="text-xs text-slate-500 mt-1">Enforced server-side on every request</p>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-4">
          <p className="text-xs font-medium text-slate-500">Token Storage</p>
          <p className="text-lg font-semibold text-emerald-700 mt-1 flex items-center gap-1.5">
            <ShieldCheck className="w-4 h-4 shrink-0" />
            <span>JS Memory</span>
          </p>
          <p className="text-xs text-slate-500 mt-1">Zero localStorage / sessionStorage writes</p>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h2 className="text-sm font-semibold text-slate-900">Decoded JWT Access Claims</h2>
            <span className="text-xs font-mono text-slate-500">Algorithm: HS256</span>
          </div>
          <div className="divide-y divide-slate-200 text-sm">
            <div className="px-5 py-3 grid grid-cols-12 gap-4">
              <span className="col-span-4 font-mono text-xs text-slate-500">sub (User ID)</span>
              <span className="col-span-8 font-mono text-xs text-slate-900 break-all">{session.claims.sub}</span>
            </div>
            <div className="px-5 py-3 grid grid-cols-12 gap-4">
              <span className="col-span-4 font-mono text-xs text-slate-500">jti (Token ID)</span>
              <span className="col-span-8 font-mono text-xs text-slate-900 break-all">{session.claims.jti}</span>
            </div>
            <div className="px-5 py-3 grid grid-cols-12 gap-4">
              <span className="col-span-4 font-mono text-xs text-slate-500">familyId</span>
              <span className="col-span-8 font-mono text-xs text-slate-900 break-all">{session.familyId}</span>
            </div>
            <div className="px-5 py-3 grid grid-cols-12 gap-4">
              <span className="col-span-4 font-mono text-xs text-slate-500">iss / aud</span>
              <span className="col-span-8 font-mono text-xs text-slate-900">
                {session.claims.iss} / {session.claims.aud}
              </span>
            </div>
            <div className="px-5 py-3 grid grid-cols-12 gap-4">
              <span className="col-span-4 font-mono text-xs text-slate-500">iat / exp</span>
              <span className="col-span-8 font-mono text-xs text-slate-900 tabular-nums">
                {session.claims.iat} / {session.claims.exp}
              </span>
            </div>
            <div className="px-5 py-3 grid grid-cols-12 gap-4">
              <span className="col-span-4 font-mono text-xs text-slate-500">permissions</span>
              <span className="col-span-8 font-mono text-xs text-slate-800 leading-relaxed">
                {session.claims.permissions.join(' · ')}
              </span>
            </div>
          </div>
        </div>

        <div className="lg:col-span-5 space-y-6">
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">Bearer Authorization Header</h2>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => setRevealRawToken((prev) => !prev)}
                  className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 hover:text-slate-900"
                >
                  {revealRawToken ? <EyeOff className="w-3.5 h-3.5" /> : <Eye className="w-3.5 h-3.5" />}
                  <span>{revealRawToken ? 'Mask' : 'Reveal'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleCopyToken}
                  className="inline-flex items-center gap-1 text-xs font-medium text-blue-700 hover:text-blue-800"
                >
                  {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            </div>

            <pre className="p-3 bg-slate-50 border border-slate-200 rounded-md text-xs font-mono text-slate-800 overflow-x-auto whitespace-pre-wrap break-all">
              Authorization: Bearer {revealRawToken ? session.accessToken : maskedToken}
            </pre>

            <div className="flex flex-wrap items-center gap-3 pt-1">
              <button
                type="button"
                onClick={handleVerifyMe}
                disabled={verifying}
                className="px-3.5 py-2 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors"
              >
                {verifying ? 'Verifying...' : 'Verify GET /api/auth/me'}
              </button>
              {previousRotatedRefreshToken && (
                <button
                  type="button"
                  onClick={handleSimulateReplay}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-amber-800 bg-amber-50 border border-amber-200 hover:bg-amber-100 rounded-md transition-colors"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Test Replay Detection</span>
                </button>
              )}
            </div>

            {verifyResult && (
              <div className="pt-2 border-t border-slate-200 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-medium text-emerald-700">
                    HTTP {verifyResult.status} OK
                  </span>
                  <span className="font-mono tabular-nums text-slate-500">
                    {verifyResult.durationMs} ms
                  </span>
                </div>
                <pre className="p-3 bg-slate-900 text-slate-100 rounded-md text-xs font-mono overflow-x-auto max-h-48">
                  {JSON.stringify(verifyResult.body, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
