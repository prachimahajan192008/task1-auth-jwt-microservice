import {useCallback, useEffect, useState, type FormEvent} from 'react';
import {AlertCircle, CheckCircle2, ShieldAlert, UserPlus} from 'lucide-react';
import {apiRequest, MicroserviceError} from '../api/client';
import type {AuthSession, PublicUser, RoleDefinition, RoleName, UserStatus} from '../types/auth';

interface UsersGovernanceViewProps {
  session: AuthSession;
  onOwnRoleRefreshNeeded: () => Promise<void>;
}

const ROLE_OPTIONS: RoleName[] = ['admin', 'manager', 'support', 'viewer'];

export function UsersGovernanceView({
  session,
  onOwnRoleRefreshNeeded,
}: UsersGovernanceViewProps) {
  const [users, setUsers] = useState<PublicUser[]>([]);
  const [roles, setRoles] = useState<RoleDefinition[]>([]);
  const [loading, setLoading] = useState(true);
  const [forbiddenMessage, setForbiddenMessage] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [search, setSearch] = useState('');

  const [showCreateForm, setShowCreateForm] = useState(false);
  const [newFullName, setNewFullName] = useState('');
  const [newEmail, setNewEmail] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newRole, setNewRole] = useState<RoleName>('viewer');
  const [creating, setCreating] = useState(false);

  const canCreate = session.user.permissions.includes('users:create');
  const canUpdateRole = session.user.permissions.includes('users:update_role');
  const canUpdateStatus = session.user.permissions.includes('users:update_status');

  const loadData = useCallback(async () => {
    setLoading(true);
    setForbiddenMessage(null);
    setErrorMsg(null);
    try {
      const rolesRes = await apiRequest<{roles: RoleDefinition[]}>('/api/roles', {
        accessToken: session.accessToken,
      });
      setRoles(rolesRes.data.roles);

      try {
        const usersRes = await apiRequest<{users: PublicUser[]}>('/api/users', {
          accessToken: session.accessToken,
        });
        setUsers(usersRes.data.users);
      } catch (err) {
        if (err instanceof MicroserviceError && err.status === 403) {
          setForbiddenMessage(err.message);
          setUsers([]);
        } else {
          throw err;
        }
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load governance data.');
    } finally {
      setLoading(false);
    }
  }, [session.accessToken]);

  useEffect(() => {
    loadData();
  }, [loadData]);

  async function handleCreateUser(event: FormEvent) {
    event.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    setCreating(true);
    try {
      const res = await apiRequest<{user: PublicUser}>('/api/users', {
        method: 'POST',
        accessToken: session.accessToken,
        body: {
          fullName: newFullName,
          email: newEmail,
          password: newPassword,
          role: newRole,
        },
      });
      setUsers((prev) => [res.data.user, ...prev]);
      setNewFullName('');
      setNewEmail('');
      setNewPassword('');
      setNewRole('viewer');
      setShowCreateForm(false);
      setSuccessMsg(`Provisioned ${res.data.user.email} with role '${res.data.user.role}'.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to create user.');
    } finally {
      setCreating(false);
    }
  }

  async function handleRoleChange(userId: string, role: RoleName) {
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await apiRequest<{user: PublicUser}>(`/api/users/${userId}/role`, {
        method: 'PATCH',
        accessToken: session.accessToken,
        body: {role},
      });
      setUsers((prev) => prev.map((u) => (u.id === userId ? res.data.user : u)));
      setSuccessMsg(`Updated ${res.data.user.email} to role '${res.data.user.role}'.`);
      if (userId === session.user.id) {
        await onOwnRoleRefreshNeeded();
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update role.');
    }
  }

  async function handleStatusToggle(user: PublicUser) {
    setErrorMsg(null);
    setSuccessMsg(null);
    const nextStatus: UserStatus = user.status === 'active' ? 'suspended' : 'active';
    try {
      const res = await apiRequest<{user: PublicUser}>(`/api/users/${user.id}/status`, {
        method: 'PATCH',
        accessToken: session.accessToken,
        body: {status: nextStatus},
      });
      setUsers((prev) => prev.map((u) => (u.id === user.id ? res.data.user : u)));
      setSuccessMsg(`Account ${res.data.user.email} marked as ${res.data.user.status}.`);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to update account status.');
    }
  }

  const filteredUsers = users.filter((u) => {
    const q = search.trim().toLowerCase();
    if (!q) return true;
    return (
      u.fullName.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q) ||
      u.role.toLowerCase().includes(q)
    );
  });

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-slate-900">Users &amp; Role Governance</h1>
          <p className="text-sm text-slate-600 mt-1">
            Manage RBAC role assignments, account activation states, and inspect the 12-permission access matrix.
          </p>
        </div>

        {canCreate && (
          <button
            type="button"
            onClick={() => setShowCreateForm((prev) => !prev)}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <UserPlus className="w-4 h-4" />
            <span>{showCreateForm ? 'Cancel' : 'Provision User'}</span>
          </button>
        )}
      </div>

      {errorMsg && (
        <div role="alert" className="p-3.5 bg-red-50 border border-red-200 rounded-md flex items-center gap-2.5 text-sm text-red-800">
          <AlertCircle className="w-4 h-4 text-red-700 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {successMsg && (
        <div className="p-3.5 bg-emerald-50 border border-emerald-200 rounded-md flex items-center gap-2.5 text-sm text-emerald-800">
          <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
          <span>{successMsg}</span>
        </div>
      )}

      {showCreateForm && canCreate && (
        <form
          onSubmit={handleCreateUser}
          className="bg-white border border-slate-200 rounded-lg p-5 space-y-4"
        >
          <h2 className="text-sm font-semibold text-slate-900">Provision New Account</h2>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <div>
              <label htmlFor="new-name" className="block text-xs font-medium text-slate-600 mb-1">
                Full Name
              </label>
              <input
                id="new-name"
                type="text"
                required
                value={newFullName}
                onChange={(e) => setNewFullName(e.target.value)}
                placeholder="Jordan Blake"
                className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <div>
              <label htmlFor="new-email" className="block text-xs font-medium text-slate-600 mb-1">
                Email Address
              </label>
              <input
                id="new-email"
                type="email"
                required
                value={newEmail}
                onChange={(e) => setNewEmail(e.target.value)}
                placeholder="jordan@company.com"
                className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <div>
              <label htmlFor="new-password" className="block text-xs font-medium text-slate-600 mb-1">
                Initial Password
              </label>
              <input
                id="new-password"
                type="password"
                required
                minLength={8}
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="Min 8 chars, letters + numbers"
                className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md"
              />
            </div>
            <div>
              <label htmlFor="new-role" className="block text-xs font-medium text-slate-600 mb-1">
                Assigned Role
              </label>
              <select
                id="new-role"
                value={newRole}
                onChange={(e) => setNewRole(e.target.value as RoleName)}
                className="w-full h-9 px-3 text-sm border border-slate-300 rounded-md bg-white font-mono"
              >
                {ROLE_OPTIONS.map((r) => (
                  <option key={r} value={r}>
                    {r}
                  </option>
                ))}
              </select>
            </div>
          </div>
          <div className="flex justify-end">
            <button
              type="submit"
              disabled={creating}
              className="px-4 py-2 text-sm font-medium text-white bg-blue-700 hover:bg-blue-800 rounded-md disabled:opacity-60"
            >
              {creating ? 'Creating...' : 'Create User Account'}
            </button>
          </div>
        </form>
      )}

      {loading ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-3">
          <div className="h-5 w-48 bg-slate-100 rounded animate-pulse" />
          <div className="h-10 w-full bg-slate-100 rounded animate-pulse" />
          <div className="h-10 w-full bg-slate-100 rounded animate-pulse" />
        </div>
      ) : forbiddenMessage ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 space-y-2">
          <div className="flex items-center gap-2 text-red-700 font-semibold text-sm">
            <ShieldAlert className="w-4 h-4 shrink-0" />
            <span>HTTP 403 Forbidden · Directory Access Restricted</span>
          </div>
          <p className="text-sm text-slate-600">{forbiddenMessage}</p>
        </div>
      ) : (
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-200 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
            <h2 className="text-sm font-semibold text-slate-900">
              Identity Directory ({filteredUsers.length})
            </h2>
            <input
              type="search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by name, email, or role..."
              className="w-full sm:w-64 h-8 px-3 text-xs border border-slate-300 rounded-md"
            />
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                  <th className="py-2.5 px-5">User</th>
                  <th className="py-2.5 px-4">Role</th>
                  <th className="py-2.5 px-4">Status</th>
                  <th className="py-2.5 px-4">Last Sign-In</th>
                  <th className="py-2.5 px-5 text-right">Governance</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-sm">
                {filteredUsers.map((user) => (
                  <tr key={user.id} className="hover:bg-slate-50/70">
                    <td className="py-3 px-5">
                      <div className="font-medium text-slate-900">{user.fullName}</div>
                      <div className="text-xs text-slate-500 font-mono">{user.email}</div>
                    </td>
                    <td className="py-3 px-4">
                      {canUpdateRole ? (
                        <select
                          aria-label={`Role for ${user.email}`}
                          value={user.role}
                          onChange={(e) => handleRoleChange(user.id, e.target.value as RoleName)}
                          className="h-8 px-2 text-xs font-mono border border-slate-300 rounded-md bg-white text-slate-900"
                        >
                          {ROLE_OPTIONS.map((r) => (
                            <option key={r} value={r}>
                              {r}
                            </option>
                          ))}
                        </select>
                      ) : (
                        <span className="font-mono text-xs text-slate-800">{user.role}</span>
                      )}
                    </td>
                    <td className="py-3 px-4">
                      <span
                        className={`text-xs font-medium ${
                          user.status === 'active' ? 'text-emerald-700' : 'text-red-700'
                        }`}
                      >
                        {user.status === 'active' ? 'Active' : 'Suspended'}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-xs font-mono tabular-nums text-slate-500">
                      {user.lastLoginAt
                        ? new Date(user.lastLoginAt).toLocaleString()
                        : 'Never'}
                    </td>
                    <td className="py-3 px-5 text-right">
                      {canUpdateStatus ? (
                        <button
                          type="button"
                          onClick={() => handleStatusToggle(user)}
                          className="text-xs font-medium text-slate-700 hover:text-slate-900 underline underline-offset-2"
                        >
                          {user.status === 'active' ? 'Suspend' : 'Reactivate'}
                        </button>
                      ) : (
                        <span className="text-xs text-slate-400">Read-only</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200">
          <h2 className="text-sm font-semibold text-slate-900">RBAC Role-Permission Matrix</h2>
        </div>
        <div className="divide-y divide-slate-200">
          {roles.map((role) => (
            <div key={role.name} className="px-5 py-4 grid grid-cols-1 md:grid-cols-12 gap-3 items-start">
              <div className="md:col-span-3">
                <div className="font-mono text-sm font-semibold text-slate-900">{role.name}</div>
                <div className="text-xs text-slate-500 font-mono tabular-nums">
                  Level {role.hierarchyLevel}
                </div>
              </div>
              <div className="md:col-span-4 text-sm text-slate-600">{role.description}</div>
              <div className="md:col-span-5 text-xs font-mono text-slate-700 leading-relaxed">
                {role.permissions.join(' · ')}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
