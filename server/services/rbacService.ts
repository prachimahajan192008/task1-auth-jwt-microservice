import type {DatabaseSync} from 'node:sqlite';
import type {PublicUser, RoleDefinition, RoleName, UserRecord} from '../types.ts';

export function getPermissionsForRole(db: DatabaseSync, roleName: RoleName): string[] {
  const rows = db
    .prepare(
      `SELECT permission_key FROM role_permissions WHERE role_name = ? ORDER BY permission_key ASC`
    )
    .all(roleName) as Array<{permission_key: string}>;

  return rows.map((row) => row.permission_key);
}

export function listRolesWithPermissions(db: DatabaseSync): RoleDefinition[] {
  const roles = db
    .prepare(`SELECT name, description, hierarchy_level FROM roles ORDER BY hierarchy_level DESC`)
    .all() as Array<{name: RoleName; description: string; hierarchy_level: number}>;

  return roles.map((role) => ({
    name: role.name,
    description: role.description,
    hierarchyLevel: role.hierarchy_level,
    permissions: getPermissionsForRole(db, role.name),
  }));
}

export function toPublicUser(db: DatabaseSync, user: UserRecord): PublicUser {
  return {
    id: user.id,
    fullName: user.full_name,
    email: user.email,
    role: user.role_name,
    status: user.status,
    permissions: getPermissionsForRole(db, user.role_name),
    createdAt: user.created_at,
    updatedAt: user.updated_at,
    lastLoginAt: user.last_login_at,
  };
}

export function countActiveAdmins(db: DatabaseSync): number {
  const row = db
    .prepare(`SELECT COUNT(*) as total FROM users WHERE role_name = 'admin' AND status = 'active'`)
    .get() as {total: number};
  return row.total;
}

export function countAllAdmins(db: DatabaseSync): number {
  const row = db
    .prepare(`SELECT COUNT(*) as total FROM users WHERE role_name = 'admin'`)
    .get() as {total: number};
  return row.total;
}
