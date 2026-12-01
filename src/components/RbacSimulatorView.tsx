import {useState} from 'react';
import {CheckCircle2, Play, ShieldAlert} from 'lucide-react';
import {apiInspect} from '../api/client';
import type {AuthSession} from '../types/auth';

interface EndpointSpec {
  id: string;
  method: 'GET' | 'POST';
  path: string;
  requiredPermission: string;
  description: string;
  defaultBody?: {
    sku: string;
    quantity: number;
    customerAccount: string;
  };
}

const ENDPOINTS: EndpointSpec[] = [
  {
    id: 'viewer-report',
    method: 'GET',
    path: '/api/protected/viewer-report',
    requiredPermission: 'orders:read',
    description: 'Operational summary report accessible to all authenticated roles (viewer, support, manager, admin).',
  },
  {
    id: 'manager-orders-get',
    method: 'GET',
    path: '/api/protected/manager-orders',
    requiredPermission: 'orders:write',
    description: 'B2B order approval queue restricted to Manager and Admin roles.',
  },
  {
    id: 'manager-orders-post',
    method: 'POST',
    path: '/api/protected/manager-orders',
    requiredPermission: 'orders:write',
    description: 'Validates and submits an authorized B2B order mutation; logs denial if caller lacks orders:write.',
    defaultBody: {
      sku: 'IND-VALVE-402',
      quantity: 50,
      customerAccount: 'Northwind Logistics',
    },
  },
  {
    id: 'admin-config',
    method: 'GET',
    path: '/api/protected/admin-config',
    requiredPermission: 'config:write',
    description: 'Security policy and database migration ledger restricted strictly to Admin.',
  },
  {
    id: 'users-directory',
    method: 'GET',
    path: '/api/users',
    requiredPermission: 'users:read',
    description: 'Identity directory restricted to Support, Manager, and Admin.',
  },
  {
    id: 'audit-logs',
    method: 'GET',
    path: '/api/audit-logs',
    requiredPermission: 'audit:read',
    description: 'Security audit trail restricted to Manager and Admin.',
  },
];

interface RbacSimulatorViewProps {
  session: AuthSession;
}

export function RbacSimulatorView({session}: RbacSimulatorViewProps) {
  const [selectedEndpoint, setSelectedEndpoint] = useState<EndpointSpec>(ENDPOINTS[0]);
  const [sku, setSku] = useState('IND-VALVE-402');
  const [quantity, setQuantity] = useState(50);
  const [customerAccount, setCustomerAccount] = useState('Northwind Logistics');
  const [sendToken, setSendToken] = useState(true);
  const [running, setRunning] = useState(false);
  const [responseState, setResponseState] = useState<{
    endpoint: string;
    method: string;
    status: number;
    ok: boolean;
    durationMs: number;
    data: unknown;
  } | null>(null);

  async function executeRequest(spec: EndpointSpec) {
    setSelectedEndpoint(spec);
    setRunning(true);
    try {
      const res = await apiInspect(spec.path, {
        method: spec.method,
        body:
          spec.method === 'POST'
            ? {sku, quantity: Number(quantity), customerAccount}
            : undefined,
        accessToken: sendToken ? session.accessToken : null,
      });
      setResponseState({
        endpoint: spec.path,
        method: spec.method,
        status: res.status,
        ok: res.ok,
        durationMs: res.durationMs,
        data: res.data,
      });
    } finally {
      setRunning(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">RBAC Endpoint Simulator</h1>
          <p className="text-sm text-slate-600 mt-1">
            Execute real HTTP requests against protected microservice endpoints as{' '}
            <span className="font-mono font-medium text-slate-900">{session.user.role}</span> and observe server-side enforcement.
          </p>
        </div>

        <label className="inline-flex items-center gap-2.5 text-sm text-slate-700 bg-white border border-slate-200 rounded-md px-3.5 py-2 cursor-pointer select-none">
          <input
            type="checkbox"
            checked={sendToken}
            onChange={(e) => setSendToken(e.target.checked)}
            className="w-4 h-4 accent-blue-700"
          />
          <span>Attach Authorization Bearer JWT</span>
        </label>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-6 bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
          {ENDPOINTS.map((spec) => {
            const hasPerm = session.user.permissions.includes(spec.requiredPermission);
            const isSelected = selectedEndpoint.id === spec.id;
            return (
              <div
                key={spec.id}
                className={`p-4 flex items-start justify-between gap-4 transition-colors ${
                  isSelected ? 'bg-slate-50' : 'hover:bg-slate-50/70'
                }`}
              >
                <div className="space-y-1 min-w-0">
                  <div className="flex items-center gap-2 text-xs font-mono">
                    <span className="font-semibold text-blue-700">{spec.method}</span>
                    <span className="text-slate-900 truncate">{spec.path}</span>
                  </div>
                  <p className="text-sm text-slate-600">{spec.description}</p>
                  <p className="text-xs text-slate-500 font-mono">
                    Requires: {spec.requiredPermission} ·{' '}
                    <span className={hasPerm && sendToken ? 'text-emerald-700' : 'text-red-700'}>
                      {!sendToken
                        ? 'Expected 401 Unauthorized'
                        : hasPerm
                          ? 'Expected 200/201 Allowed'
                          : 'Expected 403 Forbidden'}
                    </span>
                  </p>
                </div>

                <button
                  type="button"
                  onClick={() => executeRequest(spec)}
                  disabled={running}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md shrink-0 whitespace-nowrap transition-colors"
                >
                  <Play className="w-3.5 h-3.5" />
                  <span>Test</span>
                </button>
              </div>
            );
          })}
        </div>

        <div className="lg:col-span-6 space-y-4">
          {selectedEndpoint.method === 'POST' && (
            <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
              <h2 className="text-sm font-semibold text-slate-900">POST Payload Parameters</h2>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                <div>
                  <label htmlFor="sim-sku" className="block text-xs font-medium text-slate-600 mb-1">
                    SKU
                  </label>
                  <input
                    id="sim-sku"
                    type="text"
                    value={sku}
                    onChange={(e) => setSku(e.target.value)}
                    className="w-full h-9 px-2.5 text-xs font-mono border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label htmlFor="sim-qty" className="block text-xs font-medium text-slate-600 mb-1">
                    Quantity
                  </label>
                  <input
                    id="sim-qty"
                    type="number"
                    min={1}
                    value={quantity}
                    onChange={(e) => setQuantity(Number(e.target.value))}
                    className="w-full h-9 px-2.5 text-xs font-mono border border-slate-300 rounded-md"
                  />
                </div>
                <div>
                  <label htmlFor="sim-account" className="block text-xs font-medium text-slate-600 mb-1">
                    Customer Account
                  </label>
                  <input
                    id="sim-account"
                    type="text"
                    value={customerAccount}
                    onChange={(e) => setCustomerAccount(e.target.value)}
                    className="w-full h-9 px-2.5 text-xs border border-slate-300 rounded-md"
                  />
                </div>
              </div>
            </div>
          )}

          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900">Live Microservice Response</h2>
              {responseState && (
                <div className="flex items-center gap-3 text-xs font-mono tabular-nums">
                  <span
                    className={`inline-flex items-center gap-1 font-semibold ${
                      responseState.ok ? 'text-emerald-700' : 'text-red-700'
                    }`}
                  >
                    {responseState.ok ? (
                      <CheckCircle2 className="w-3.5 h-3.5" />
                    ) : (
                      <ShieldAlert className="w-3.5 h-3.5" />
                    )}
                    <span>
                      HTTP {responseState.status} {responseState.ok ? 'Authorized' : 'Blocked'}
                    </span>
                  </span>
                  <span className="text-slate-500">{responseState.durationMs} ms</span>
                </div>
              )}
            </div>

            {!responseState ? (
              <div className="p-8 text-center text-sm text-slate-500">
                Select any endpoint on the left and click <span className="font-medium text-slate-700">Test</span> to inspect the live response and RBAC enforcement.
              </div>
            ) : (
              <div className="p-5 space-y-3">
                <div className="text-xs font-mono text-slate-600">
                  {responseState.method} {responseState.endpoint}
                </div>
                <pre className="p-4 bg-slate-900 text-slate-100 rounded-md text-xs font-mono overflow-x-auto max-h-[420px]">
                  {JSON.stringify(responseState.data, null, 2)}
                </pre>
              </div>
            )}
          </div>
        </div>
      </div>
    </div>
  );
}
