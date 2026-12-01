const ROUTE_CATALOG = [
  {method: 'GET', path: '/api/health', auth: 'Public', permission: 'None', purpose: 'Service liveness and applied migration count'},
  {method: 'GET', path: '/api/auth/bootstrap-status', auth: 'Public', permission: 'None', purpose: 'Reports whether initial admin claim is available'},
  {method: 'POST', path: '/api/auth/bootstrap-admin', auth: 'Public (One-time)', permission: 'None', purpose: 'Atomically claims initial administrator account'},
  {method: 'POST', path: '/api/auth/register', auth: 'Public', permission: 'None', purpose: 'Registers a new user with least-privilege viewer role'},
  {method: 'POST', path: '/api/auth/login', auth: 'Public', permission: 'None', purpose: 'Verifies scrypt hash and issues HS256 JWT + refresh token'},
  {method: 'POST', path: '/api/auth/refresh', auth: 'Refresh Token', permission: 'None', purpose: 'Rotates refresh token with reuse-detection family revocation'},
  {method: 'POST', path: '/api/auth/logout', auth: 'Refresh Token', permission: 'None', purpose: 'Revokes refresh token family on sign out'},
  {method: 'POST', path: '/api/auth/logout-all', auth: 'Bearer JWT', permission: 'Authenticated', purpose: 'Revokes all active refresh families for current user'},
  {method: 'GET', path: '/api/auth/me', auth: 'Bearer JWT', permission: 'Authenticated', purpose: 'Returns current subject profile, live permissions, and JWT claims'},
  {method: 'GET', path: '/api/roles', auth: 'Bearer JWT', permission: 'roles:read', purpose: 'Lists all RBAC roles and permission bindings'},
  {method: 'GET', path: '/api/users', auth: 'Bearer JWT', permission: 'users:read', purpose: 'Lists identity directory without password hashes'},
  {method: 'POST', path: '/api/users', auth: 'Bearer JWT', permission: 'users:create', purpose: 'Provisions a user with an explicit RBAC role'},
  {method: 'PATCH', path: '/api/users/:id/role', auth: 'Bearer JWT', permission: 'users:update_role', purpose: 'Updates user role with last-admin protection'},
  {method: 'PATCH', path: '/api/users/:id/status', auth: 'Bearer JWT', permission: 'users:update_status', purpose: 'Activates or suspends account and revokes active tokens'},
  {method: 'GET', path: '/api/sessions', auth: 'Bearer JWT', permission: 'sessions:read', purpose: 'Inspects active and rotated refresh token families'},
  {method: 'POST', path: '/api/sessions/:id/revoke', auth: 'Bearer JWT', permission: 'sessions:revoke', purpose: 'Revokes a specific refresh token family'},
  {method: 'GET', path: '/api/audit-logs', auth: 'Bearer JWT', permission: 'audit:read', purpose: 'Queries immutable security audit trail'},
  {method: 'GET', path: '/api/protected/viewer-report', auth: 'Bearer JWT', permission: 'orders:read', purpose: 'Protected summary resource accessible to all roles'},
  {method: 'GET', path: '/api/protected/manager-orders', auth: 'Bearer JWT', permission: 'orders:write', purpose: 'Protected order queue restricted to Manager and Admin'},
  {method: 'POST', path: '/api/protected/manager-orders', auth: 'Bearer JWT', permission: 'orders:write', purpose: 'Protected order mutation endpoint with Zod validation'},
  {method: 'GET', path: '/api/protected/admin-config', auth: 'Bearer JWT', permission: 'config:write', purpose: 'Protected security policy & migration ledger for Admin'},
];

export function ApiDocsView() {
  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end sm:justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Microservice API Reference</h1>
          <p className="text-sm text-slate-600 mt-1">
            Complete REST contract, JWT verification guarantees, and relational SQLite schema design.
          </p>
        </div>
        <a
          href="https://task1-auth-jwt-microservice.vercel.app"
          target="_blank"
          rel="noopener noreferrer"
          className="text-xs font-mono text-blue-700 hover:text-blue-800 underline underline-offset-2 whitespace-nowrap shrink-0"
        >
          https://task1-auth-jwt-microservice.vercel.app
        </a>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
          <h2 className="text-sm font-semibold text-slate-900">HTTP Endpoints</h2>
          <span className="text-xs font-mono text-slate-500">{ROUTE_CATALOG.length} routes</span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-5">Method</th>
                <th className="py-2.5 px-4">Endpoint</th>
                <th className="py-2.5 px-4">Auth</th>
                <th className="py-2.5 px-4">Permission</th>
                <th className="py-2.5 px-5">Behavior</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-xs">
              {ROUTE_CATALOG.map((route) => (
                <tr key={`${route.method}-${route.path}`} className="hover:bg-slate-50/70">
                  <td className="py-2.5 px-5 font-mono font-semibold text-blue-700 whitespace-nowrap">
                    {route.method}
                  </td>
                  <td className="py-2.5 px-4 font-mono text-slate-900 whitespace-nowrap">
                    {route.path}
                  </td>
                  <td className="py-2.5 px-4 text-slate-600 whitespace-nowrap">{route.auth}</td>
                  <td className="py-2.5 px-4 font-mono text-slate-700 whitespace-nowrap">
                    {route.permission}
                  </td>
                  <td className="py-2.5 px-5 text-slate-600">{route.purpose}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2.5">
          <h3 className="text-sm font-semibold text-slate-900">Cryptographic Controls</h3>
          <ul className="text-sm text-slate-600 space-y-1.5 list-disc pl-5">
            <li>Passwords hashed with per-user 16-byte random salt via Node.js <code className="font-mono text-xs">crypto.scrypt</code> (N=16384, r=8, p=1) and verified with <code className="font-mono text-xs">timingSafeEqual</code>.</li>
            <li>Access JWTs signed with <code className="font-mono text-xs">HS256</code> using an ephemeral 256-bit CSPRNG runtime key or configured <code className="font-mono text-xs">JWT_SECRET</code>.</li>
            <li>Refresh tokens are 48-byte CSPRNG opaque strings stored exclusively as SHA-256 digests in SQLite.</li>
          </ul>
        </div>

        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2.5">
          <h3 className="text-sm font-semibold text-slate-900">Relational Schema &amp; Migrations</h3>
          <ul className="text-sm text-slate-600 space-y-1.5 list-disc pl-5">
            <li>Versioned migration runner tracks applied scripts in <code className="font-mono text-xs">schema_migrations</code> inside atomic transactions.</li>
            <li>Normalized tables: <code className="font-mono text-xs">users</code>, <code className="font-mono text-xs">roles</code>, <code className="font-mono text-xs">permissions</code>, <code className="font-mono text-xs">role_permissions</code>, <code className="font-mono text-xs">refresh_tokens</code>, and <code className="font-mono text-xs">audit_logs</code>.</li>
            <li>Zero external third-party APIs or external service tokens required.</li>
          </ul>
        </div>
      </div>
    </div>
  );
}
