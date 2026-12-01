import {useEffect, useRef, useState, type FormEvent} from 'react';
import {AlertCircle, Eye, EyeOff, KeyRound, Lock, ShieldCheck} from 'lucide-react';
import {apiRequest, MicroserviceError} from '../api/client';
import type {AuthSession} from '../types/auth';

type AuthMode = 'bootstrap' | 'login' | 'register';

interface AuthGateProps {
  bootstrapRequired: boolean;
  onAuthenticated: (session: AuthSession) => void;
}

export function AuthGate({bootstrapRequired, onAuthenticated}: AuthGateProps) {
  const [mode, setMode] = useState<AuthMode>(bootstrapRequired ? 'bootstrap' : 'login');
  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const fullNameInputRef = useRef<HTMLInputElement>(null);
  const emailInputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    setMode(bootstrapRequired ? 'bootstrap' : 'login');
  }, [bootstrapRequired]);

  function handleHeaderCta() {
    const targetMode: AuthMode = bootstrapRequired ? 'bootstrap' : 'login';
    setErrorMsg(null);
    setMode(targetMode);
    requestAnimationFrame(() => {
      const targetInput = targetMode === 'bootstrap' ? fullNameInputRef.current : emailInputRef.current;
      targetInput?.scrollIntoView({behavior: 'smooth', block: 'center'});
      targetInput?.focus();
    });
  }

  async function handleSubmit(event: FormEvent) {
    event.preventDefault();
    setErrorMsg(null);
    setSubmitting(true);

    try {
      if (mode === 'bootstrap') {
        const res = await apiRequest<AuthSession>('/api/auth/bootstrap-admin', {
          method: 'POST',
          body: {fullName, email, password},
        });
        onAuthenticated(res.data);
        return;
      }

      if (mode === 'register') {
        const res = await apiRequest<AuthSession>('/api/auth/register', {
          method: 'POST',
          body: {fullName, email, password},
        });
        onAuthenticated(res.data);
        return;
      }

      const res = await apiRequest<AuthSession>('/api/auth/login', {
        method: 'POST',
        body: {email, password},
      });
      onAuthenticated(res.data);
    } catch (err) {
      if (err instanceof MicroserviceError) {
        setErrorMsg(err.message);
      } else {
        setErrorMsg('Unable to reach authentication service.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      <header className="border-b border-slate-200 bg-white">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <span className="text-lg font-semibold tracking-tight text-slate-900 whitespace-nowrap shrink-0">
            AuthCore
          </span>
          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600">
            <a href="#architecture" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
              Architecture
            </a>
            <a href="#rbac-model" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
              RBAC Model
            </a>
            <a href="#security" className="hover:text-slate-900 transition-colors whitespace-nowrap shrink-0">
              Token Lifecycle
            </a>
          </nav>
          <button
            type="button"
            onClick={handleHeaderCta}
            className="px-4 py-2 text-sm font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 transition-colors whitespace-nowrap shrink-0 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-700 focus-visible:ring-offset-2"
          >
            {bootstrapRequired ? 'Claim Admin' : 'Sign In'}
          </button>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10 lg:py-16 grid grid-cols-1 lg:grid-cols-12 gap-10 items-start">
        <section className="lg:col-span-7 space-y-8">
          <div className="space-y-4">
            <p className="text-xs font-medium text-slate-500 tracking-wide">
              Role-Based Access Control · HS256 JWT Microservice
            </p>
            <h1 className="text-3xl sm:text-4xl font-bold tracking-tight text-slate-900 leading-tight max-w-xl">
              Identity governance, JWT rotation, and verifiable RBAC enforcement.
            </h1>
            <p className="text-base text-slate-600 leading-relaxed max-w-2xl">
              A self-contained authentication and authorization microservice backed by relational SQLite
              migrations, salted scrypt credentials, SHA-256 refresh token families, and an immutable
              security audit ledger.
            </p>
          </div>

          <div id="architecture" className="border-t border-slate-200 pt-6 grid grid-cols-1 sm:grid-cols-3 gap-6">
            <div className="space-y-1.5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <KeyRound className="w-4 h-4 text-blue-700 shrink-0" />
                <span>Stateless Access JWT</span>
              </div>
              <p className="text-sm text-slate-600 leading-relaxed">
                Short-lived HS256 Bearer tokens carrying verified subject, role, and permission claims in memory.
              </p>
            </div>

            <div id="security" className="space-y-1.5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <Lock className="w-4 h-4 text-blue-700 shrink-0" />
                <span>Reuse-Safe Rotation</span>
              </div>
              <p className="text-sm text-slate-600 leading-relaxed">
                Opaque refresh tokens are SHA-256 hashed in SQLite. Replaying a rotated token revokes the family.
              </p>
            </div>

            <div id="rbac-model" className="space-y-1.5">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900">
                <ShieldCheck className="w-4 h-4 text-blue-700 shrink-0" />
                <span>4-Tier RBAC Matrix</span>
              </div>
              <p className="text-sm text-slate-600 leading-relaxed">
                Middleware validates live account status and 12 granular permissions across Admin, Manager, Support, and Viewer.
              </p>
            </div>
          </div>

          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">Default Role Hierarchy</h2>
              <span className="text-xs text-slate-500 font-mono">4 roles · 12 permissions</span>
            </div>
            <div className="divide-y divide-slate-200 text-sm">
              <div className="px-5 py-3 grid grid-cols-12 gap-4 items-center">
                <span className="col-span-3 font-mono font-medium text-slate-900">admin</span>
                <span className="col-span-7 text-slate-600">Full user, role, session, order, and policy control</span>
                <span className="col-span-2 text-right font-mono tabular-nums text-slate-500">12 perms</span>
              </div>
              <div className="px-5 py-3 grid grid-cols-12 gap-4 items-center">
                <span className="col-span-3 font-mono font-medium text-slate-900">manager</span>
                <span className="col-span-7 text-slate-600">Directory read, audit inspection, order approvals</span>
                <span className="col-span-2 text-right font-mono tabular-nums text-slate-500">7 perms</span>
              </div>
              <div className="px-5 py-3 grid grid-cols-12 gap-4 items-center">
                <span className="col-span-3 font-mono font-medium text-slate-900">support</span>
                <span className="col-span-7 text-slate-600">User directory, active sessions, read-only orders</span>
                <span className="col-span-2 text-right font-mono tabular-nums text-slate-500">4 perms</span>
              </div>
              <div className="px-5 py-3 grid grid-cols-12 gap-4 items-center">
                <span className="col-span-3 font-mono font-medium text-slate-900">viewer</span>
                <span className="col-span-7 text-slate-600">Default self-registration role with report read access</span>
                <span className="col-span-2 text-right font-mono tabular-nums text-slate-500">2 perms</span>
              </div>
            </div>
          </div>
        </section>

        <section className="lg:col-span-5 bg-white border border-slate-200 rounded-lg p-6 lg:p-8">
          <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-lg mb-6">
            {bootstrapRequired && (
              <button
                type="button"
                onClick={() => {
                  setErrorMsg(null);
                  setMode('bootstrap');
                }}
                className={`flex-1 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                  mode === 'bootstrap'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                Initial Admin
              </button>
            )}
            <button
              type="button"
              onClick={() => {
                setErrorMsg(null);
                setMode('login');
              }}
              className={`flex-1 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                mode === 'login'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Sign In
            </button>
            <button
              type="button"
              onClick={() => {
                setErrorMsg(null);
                setMode('register');
              }}
              className={`flex-1 px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 ${
                mode === 'register'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              Create Account
            </button>
          </div>

          <div className="mb-5">
            <h2 className="text-xl font-semibold text-slate-900">
              {mode === 'bootstrap'
                ? 'Claim Initial Administrator'
                : mode === 'register'
                  ? 'Register Standard Account'
                  : 'Sign In to Workspace'}
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              {mode === 'bootstrap'
                ? 'No administrator account exists yet. Create the first admin credential to initialize governance; this setup route locks permanently once claimed.'
                : mode === 'register'
                  ? 'Self-registered accounts are automatically provisioned with the least-privilege viewer role.'
                  : 'Authenticate with your registered email and password to receive a Bearer JWT and refresh token.'}
            </p>
          </div>

          {errorMsg && (
            <div
              role="alert"
              className="mb-5 p-3.5 rounded-md border border-red-200 bg-red-50 flex items-start gap-2.5 text-sm text-red-800"
            >
              <AlertCircle className="w-4 h-4 text-red-700 shrink-0 mt-0.5" />
              <span>{errorMsg}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-4">
            {(mode === 'bootstrap' || mode === 'register') && (
              <div>
                <label htmlFor="auth-fullname" className="block text-sm font-medium text-slate-700 mb-1.5">
                  Full Name
                </label>
                <input
                  ref={fullNameInputRef}
                  id="auth-fullname"
                  type="text"
                  required
                  minLength={2}
                  maxLength={100}
                  value={fullName}
                  onChange={(e) => setFullName(e.target.value)}
                  placeholder="Alex Rivera"
                  className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
                />
              </div>
            )}

            <div>
              <label htmlFor="auth-email" className="block text-sm font-medium text-slate-700 mb-1.5">
                Email Address
              </label>
              <input
                ref={emailInputRef}
                id="auth-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@company.com"
                className="w-full h-10 px-3 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
              />
            </div>

            <div>
              <label htmlFor="auth-password" className="block text-sm font-medium text-slate-700 mb-1.5">
                Password
              </label>
              <div className="relative">
                <input
                  id="auth-password"
                  type={showPassword ? 'text' : 'password'}
                  required
                  minLength={mode === 'login' ? 1 : 8}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  placeholder={mode === 'login' ? 'Enter password' : 'Min 8 chars, letters + numbers'}
                  className="w-full h-10 pl-3 pr-10 text-sm bg-white border border-slate-300 rounded-md text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-blue-700 focus:border-blue-700"
                />
                <button
                  type="button"
                  onClick={() => setShowPassword((prev) => !prev)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 p-1 text-slate-500 hover:text-slate-800"
                >
                  {showPassword ? <EyeOff className="w-4 h-4" /> : <Eye className="w-4 h-4" />}
                </button>
              </div>
              {mode !== 'login' && (
                <p className="text-xs text-slate-500 mt-1.5">
                  Requires at least 8 characters with at least one letter and one number.
                </p>
              )}
            </div>

            <button
              type="submit"
              disabled={submitting}
              className="w-full h-10 px-4 text-sm font-medium text-white bg-blue-700 rounded-md hover:bg-blue-800 disabled:opacity-60 transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-700 focus-visible:ring-offset-2"
            >
              {submitting
                ? 'Authenticating...'
                : mode === 'bootstrap'
                  ? 'Create Admin & Sign In'
                  : mode === 'register'
                    ? 'Create Account'
                    : 'Sign In'}
            </button>
          </form>
        </section>
      </main>
    </div>
  );
}
