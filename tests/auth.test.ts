import assert from 'node:assert/strict';
import http from 'node:http';
import {after, before, describe, it} from 'node:test';
import {createMicroserviceApp} from '../server/app.ts';

let server: http.Server;
let baseUrl: string;

async function requestJson(
  path: string,
  options?: {method?: string; body?: unknown; token?: string}
): Promise<{status: number; data: any}> {
  const headers: Record<string, string> = {};
  if (options?.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options?.token) {
    headers['Authorization'] = `Bearer ${options.token}`;
  }

  const res = await fetch(`${baseUrl}${path}`, {
    method: options?.method ?? 'GET',
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const data = await res.json();
  return {status: res.status, data};
}

describe('AuthCore RBAC & JWT Microservice Integration Suite', () => {
  before(async () => {
    const instance = createMicroserviceApp({
      configOverrides: {dbPath: ':memory:'},
      disableRateLimit: true,
    });
    server = http.createServer(instance.app);
    await new Promise<void>((resolve) => {
      server.listen(0, '127.0.0.1', () => resolve());
    });
    const addr = server.address();
    if (!addr || typeof addr === 'string') {
      throw new Error('Failed to bind ephemeral test port');
    }
    baseUrl = `http://127.0.0.1:${addr.port}`;
  });

  after(async () => {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
  });

  let adminToken = '';
  let adminId = '';
  let viewerToken = '';
  let viewerRefresh = '';
  let viewerId = '';

  it('reports health and requires initial admin bootstrap before any admin exists', async () => {
    const health = await requestJson('/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.data.status, 'ok');
    assert.ok(health.data.migrationsCount >= 2);

    const status = await requestJson('/api/auth/bootstrap-status');
    assert.equal(status.status, 200);
    assert.equal(status.data.bootstrapRequired, true);
  });

  it('atomically bootstraps the first admin and locks subsequent bootstrap attempts', async () => {
    const first = await requestJson('/api/auth/bootstrap-admin', {
      method: 'POST',
      body: {
        fullName: 'Root Administrator',
        email: 'admin@example.com',
        password: 'AdminPass123',
      },
    });
    assert.equal(first.status, 201);
    assert.equal(first.data.user.role, 'admin');
    assert.ok(first.data.accessToken);
    adminToken = first.data.accessToken;
    adminId = first.data.user.id;

    const second = await requestJson('/api/auth/bootstrap-admin', {
      method: 'POST',
      body: {
        fullName: 'Second Admin',
        email: 'admin2@example.com',
        password: 'AdminPass123',
      },
    });
    assert.equal(second.status, 409);
    assert.equal(second.data.error.code, 'BOOTSTRAP_LOCKED');
  });

  it('registers standard users as least-privilege viewer and rejects invalid credentials', async () => {
    const reg = await requestJson('/api/auth/register', {
      method: 'POST',
      body: {
        fullName: 'Viewer Member',
        email: 'viewer@example.com',
        password: 'ViewerPass123',
        role: 'admin',
      },
    });
    assert.equal(reg.status, 201);
    assert.equal(reg.data.user.role, 'viewer');
    viewerToken = reg.data.accessToken;
    viewerRefresh = reg.data.refreshToken;
    viewerId = reg.data.user.id;

    const badLogin = await requestJson('/api/auth/login', {
      method: 'POST',
      body: {email: 'viewer@example.com', password: 'WrongPassword1'},
    });
    assert.equal(badLogin.status, 401);
    assert.equal(badLogin.data.error.code, 'INVALID_CREDENTIALS');
  });

  it('enforces granular RBAC permissions across protected endpoints', async () => {
    const unauth = await requestJson('/api/protected/viewer-report');
    assert.equal(unauth.status, 401);

    const viewerOk = await requestJson('/api/protected/viewer-report', {
      token: viewerToken,
    });
    assert.equal(viewerOk.status, 200);

    const viewerDeniedManager = await requestJson('/api/protected/manager-orders', {
      token: viewerToken,
    });
    assert.equal(viewerDeniedManager.status, 403);
    assert.equal(viewerDeniedManager.data.error.code, 'FORBIDDEN');

    const viewerDeniedAdmin = await requestJson('/api/protected/admin-config', {
      token: viewerToken,
    });
    assert.equal(viewerDeniedAdmin.status, 403);

    const adminOk = await requestJson('/api/protected/admin-config', {
      token: adminToken,
    });
    assert.equal(adminOk.status, 200);
    assert.equal(adminOk.data.policy.jwtAlgorithm, 'HS256');
  });

  it('applies live role updates immediately and protects last active admin', async () => {
    const promote = await requestJson(`/api/users/${viewerId}/role`, {
      method: 'PATCH',
      token: adminToken,
      body: {role: 'manager'},
    });
    assert.equal(promote.status, 200);
    assert.equal(promote.data.user.role, 'manager');

    const managerOrders = await requestJson('/api/protected/manager-orders', {
      method: 'POST',
      token: viewerToken,
      body: {
        sku: 'PIPE-900',
        quantity: 25,
        customerAccount: 'Acme Industrial',
      },
    });
    assert.equal(managerOrders.status, 201);
    assert.equal(managerOrders.data.authorizedByRole, 'manager');

    const demoteLastAdmin = await requestJson(`/api/users/${adminId}/role`, {
      method: 'PATCH',
      token: adminToken,
      body: {role: 'viewer'},
    });
    assert.equal(demoteLastAdmin.status, 409);
    assert.equal(demoteLastAdmin.data.error.code, 'LAST_ADMIN_PROTECTED');
  });

  it('rotates refresh tokens and revokes entire family on token reuse', async () => {
    const rotated = await requestJson('/api/auth/refresh', {
      method: 'POST',
      body: {refreshToken: viewerRefresh},
    });
    assert.equal(rotated.status, 200);
    assert.notEqual(rotated.data.refreshToken, viewerRefresh);

    const replay = await requestJson('/api/auth/refresh', {
      method: 'POST',
      body: {refreshToken: viewerRefresh},
    });
    assert.equal(replay.status, 401);
    assert.equal(replay.data.error.code, 'TOKEN_REUSE_DETECTED');

    const followUpWithNewToken = await requestJson('/api/auth/refresh', {
      method: 'POST',
      body: {refreshToken: rotated.data.refreshToken},
    });
    assert.equal(followUpWithNewToken.status, 401);
  });

  it('blocks suspended users immediately and records audit trail events', async () => {
    const suspend = await requestJson(`/api/users/${viewerId}/status`, {
      method: 'PATCH',
      token: adminToken,
      body: {status: 'suspended'},
    });
    assert.equal(suspend.status, 200);
    assert.equal(suspend.data.user.status, 'suspended');

    const blocked = await requestJson('/api/protected/viewer-report', {
      token: viewerToken,
    });
    assert.equal(blocked.status, 403);
    assert.equal(blocked.data.error.code, 'ACCOUNT_SUSPENDED');

    const logs = await requestJson('/api/audit-logs?limit=50', {
      token: adminToken,
    });
    assert.equal(logs.status, 200);
    const actions = new Set(logs.data.logs.map((l: {action: string}) => l.action));
    assert.ok(actions.has('ADMIN_BOOTSTRAPPED'));
    assert.ok(actions.has('REGISTER'));
    assert.ok(actions.has('LOGIN_FAILED'));
    assert.ok(actions.has('ACCESS_DENIED'));
    assert.ok(actions.has('ROLE_UPDATED'));
    assert.ok(actions.has('TOKEN_REUSE_DETECTED'));
    assert.ok(actions.has('USER_STATUS_UPDATED'));
  });
});
