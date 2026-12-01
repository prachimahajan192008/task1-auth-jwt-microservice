import type {DatabaseSync} from 'node:sqlite';

interface Migration {
  name: string;
  run: (db: DatabaseSync) => void;
}

const MIGRATIONS: Migration[] = [
  {
    name: '001_initial_schema',
    run: (db) => {
      db.exec(`
        CREATE TABLE IF NOT EXISTS roles (
          name TEXT PRIMARY KEY,
          description TEXT NOT NULL,
          hierarchy_level INTEGER NOT NULL,
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS permissions (
          key TEXT PRIMARY KEY,
          description TEXT NOT NULL,
          resource TEXT NOT NULL,
          action TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS role_permissions (
          role_name TEXT NOT NULL REFERENCES roles(name) ON DELETE CASCADE,
          permission_key TEXT NOT NULL REFERENCES permissions(key) ON DELETE CASCADE,
          PRIMARY KEY (role_name, permission_key)
        );

        CREATE TABLE IF NOT EXISTS users (
          id TEXT PRIMARY KEY,
          full_name TEXT NOT NULL,
          email TEXT NOT NULL UNIQUE,
          password_hash TEXT NOT NULL,
          role_name TEXT NOT NULL REFERENCES roles(name),
          status TEXT NOT NULL CHECK(status IN ('active', 'suspended')) DEFAULT 'active',
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL,
          last_login_at TEXT
        );

        CREATE TABLE IF NOT EXISTS refresh_tokens (
          id TEXT PRIMARY KEY,
          user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
          family_id TEXT NOT NULL,
          token_hash TEXT NOT NULL UNIQUE,
          expires_at TEXT NOT NULL,
          revoked_at TEXT,
          replaced_by_id TEXT,
          user_agent TEXT,
          ip_address TEXT,
          created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
          id TEXT PRIMARY KEY,
          actor_user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
          actor_email TEXT,
          actor_role TEXT,
          action TEXT NOT NULL,
          target_type TEXT,
          target_id TEXT,
          outcome TEXT NOT NULL CHECK(outcome IN ('success', 'denied', 'failure')),
          http_method TEXT,
          http_path TEXT,
          ip_address TEXT,
          details_json TEXT,
          created_at TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_users_email ON users(email);
        CREATE INDEX IF NOT EXISTS idx_users_role ON users(role_name);
        CREATE INDEX IF NOT EXISTS idx_refresh_tokens_user ON refresh_tokens(user_id);
        CREATE INDEX IF NOT EXISTS idx_refresh_tokens_family ON refresh_tokens(family_id);
        CREATE INDEX IF NOT EXISTS idx_audit_logs_created ON audit_logs(created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
      `);
    },
  },
  {
    name: '002_seed_rbac_matrix',
    run: (db) => {
      const now = new Date().toISOString();

      const insertRole = db.prepare(
        `INSERT OR IGNORE INTO roles (name, description, hierarchy_level, created_at) VALUES (?, ?, ?, ?)`
      );
      insertRole.run(
        'admin',
        'Full platform authority including identity governance, role assignment, session revocation, and system configuration.',
        100,
        now
      );
      insertRole.run(
        'manager',
        'Operational lead authorized to view user directory, inspect audit trails, and manage order workflows.',
        70,
        now
      );
      insertRole.run(
        'support',
        'Customer and operations support authorized to read user profiles, inspect active sessions, and read orders.',
        40,
        now
      );
      insertRole.run(
        'viewer',
        'Standard authenticated member with read-only access to personal profile and operational summary reports.',
        10,
        now
      );

      const permissions: Array<[string, string, string, string]> = [
        ['users:read', 'View directory of registered users and assigned roles', 'users', 'read'],
        ['users:create', 'Provision new user accounts with explicit initial roles', 'users', 'create'],
        ['users:update_role', 'Assign or modify RBAC roles on user accounts', 'users', 'update_role'],
        ['users:update_status', 'Activate or suspend user accounts', 'users', 'update_status'],
        ['roles:read', 'Inspect RBAC role definitions and permission mappings', 'roles', 'read'],
        ['sessions:read', 'View active and revoked refresh token families', 'sessions', 'read'],
        ['sessions:revoke', 'Revoke active refresh token sessions across users', 'sessions', 'revoke'],
        ['audit:read', 'Inspect immutable authentication and authorization audit logs', 'audit', 'read'],
        ['orders:read', 'Read protected B2B order and inventory records', 'orders', 'read'],
        ['orders:write', 'Create or approve B2B order records', 'orders', 'write'],
        ['config:read', 'Inspect microservice security configuration and migration state', 'config', 'read'],
        ['config:write', 'Update microservice policy thresholds and security controls', 'config', 'write'],
      ];

      const insertPerm = db.prepare(
        `INSERT OR IGNORE INTO permissions (key, description, resource, action) VALUES (?, ?, ?, ?)`
      );
      for (const [key, description, resource, action] of permissions) {
        insertPerm.run(key, description, resource, action);
      }

      const matrix: Record<string, string[]> = {
        admin: permissions.map(([key]) => key),
        manager: [
          'users:read',
          'roles:read',
          'sessions:read',
          'audit:read',
          'orders:read',
          'orders:write',
          'config:read',
        ],
        support: ['users:read', 'roles:read', 'sessions:read', 'orders:read'],
        viewer: ['roles:read', 'orders:read'],
      };

      const insertMapping = db.prepare(
        `INSERT OR IGNORE INTO role_permissions (role_name, permission_key) VALUES (?, ?)`
      );
      for (const [roleName, permKeys] of Object.entries(matrix)) {
        for (const permKey of permKeys) {
          insertMapping.run(roleName, permKey);
        }
      }
    },
  },
];

export function runMigrations(db: DatabaseSync): string[] {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedStmt = db.prepare(`SELECT name FROM schema_migrations`);
  const existingRows = appliedStmt.all() as Array<{name: string}>;
  const appliedSet = new Set(existingRows.map((r) => r.name));
  const newlyApplied: string[] = [];

  for (const migration of MIGRATIONS) {
    if (appliedSet.has(migration.name)) {
      continue;
    }
    db.exec('BEGIN IMMEDIATE');
    try {
      migration.run(db);
      db.prepare(`INSERT INTO schema_migrations (name, applied_at) VALUES (?, ?)`).run(
        migration.name,
        new Date().toISOString()
      );
      db.exec('COMMIT');
      newlyApplied.push(migration.name);
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }
  }

  return newlyApplied;
}
