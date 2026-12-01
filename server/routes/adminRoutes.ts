import crypto from 'node:crypto';
import {Router} from 'express';
import type {DatabaseSync} from 'node:sqlite';
import {z} from 'zod';
import type {AppConfig} from '../config.ts';
import {
  authenticateJwt,
  getClientIp,
  requirePermission,
} from '../middleware/authMiddleware.ts';
import {hashPassword} from '../security/crypto.ts';
import {listAuditLogs, recordAuditEvent} from '../services/auditService.ts';
import {
  countActiveAdmins,
  listRolesWithPermissions,
  toPublicUser,
} from '../services/rbacService.ts';
import {ROLE_NAMES, USER_STATUSES, type UserRecord} from '../types.ts';

const createUserSchema = z.object({
  fullName: z.string().trim().min(2, 'Full name is required').max(100),
  email: z.string().trim().email('Valid email address is required').max(254),
  password: z
    .string()
    .min(8, 'Password must be at least 8 characters long')
    .max(128)
    .regex(/[A-Za-z]/, 'Password must contain at least one letter')
    .regex(/[0-9]/, 'Password must contain at least one number'),
  role: z.enum(ROLE_NAMES),
});

const updateRoleSchema = z.object({
  role: z.enum(ROLE_NAMES),
});

const updateStatusSchema = z.object({
  status: z.enum(USER_STATUSES),
});

const orderSimulationSchema = z.object({
  sku: z.string().trim().min(2).max(40),
  quantity: z.number().int().min(1).max(10000),
  customerAccount: z.string().trim().min(2).max(100),
});

export function createAdminRoutes(db: DatabaseSync, config: AppConfig): Router {
  const router = Router();
  const requireAuth = authenticateJwt(db, config);

  router.get('/roles', requireAuth, requirePermission(db, 'roles:read'), (_req, res) => {
    const roles = listRolesWithPermissions(db);
    const permissions = db
      .prepare(`SELECT key, description, resource, action FROM permissions ORDER BY key ASC`)
      .all();
    res.json({roles, permissions});
  });

  router.get('/users', requireAuth, requirePermission(db, 'users:read'), (_req, res) => {
    const users = db
      .prepare(`SELECT * FROM users ORDER BY created_at DESC`)
      .all() as unknown as UserRecord[];

    res.json({
      users: users.map((u) => toPublicUser(db, u)),
    });
  });

  router.post(
    '/users',
    requireAuth,
    requirePermission(db, 'users:create'),
    async (req, res, next) => {
      try {
        const parsed = createUserSchema.safeParse(req.body);
        if (!parsed.success) {
          res.status(400).json({
            error: {
              code: 'VALIDATION_ERROR',
              message: parsed.error.issues[0]?.message ?? 'Invalid user payload.',
              details: parsed.error.flatten().fieldErrors,
            },
          });
          return;
        }

        const normalizedEmail = parsed.data.email.toLowerCase();
        const existing = db
          .prepare(`SELECT id FROM users WHERE email = ?`)
          .get(normalizedEmail) as {id: string} | undefined;

        if (existing) {
          res.status(409).json({
            error: {
              code: 'EMAIL_IN_USE',
              message: 'A user with this email already exists.',
            },
          });
          return;
        }

        const passwordHash = await hashPassword(parsed.data.password);
        const now = new Date().toISOString();
        const userId = crypto.randomUUID();

        db.prepare(
          `INSERT INTO users (id, full_name, email, password_hash, role_name, status, created_at, updated_at, last_login_at)
           VALUES (?, ?, ?, ?, ?, 'active', ?, ?, NULL)`
        ).run(userId, parsed.data.fullName, normalizedEmail, passwordHash, parsed.data.role, now, now);

        const created = db
          .prepare(`SELECT * FROM users WHERE id = ?`)
          .get(userId) as unknown as UserRecord;

        recordAuditEvent(db, {
          actorUserId: req.auth!.user.id,
          actorEmail: req.auth!.user.email,
          actorRole: req.auth!.user.role_name,
          action: 'USER_CREATED',
          targetType: 'user',
          targetId: created.id,
          outcome: 'success',
          httpMethod: req.method,
          httpPath: req.originalUrl,
          ipAddress: getClientIp(req),
          details: {targetEmail: created.email, assignedRole: created.role_name},
        });

        res.status(201).json({user: toPublicUser(db, created)});
      } catch (err) {
        next(err);
      }
    }
  );

  router.patch(
    '/users/:id/role',
    requireAuth,
    requirePermission(db, 'users:update_role'),
    (req, res) => {
      const parsed = updateRoleSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Invalid role selected.',
          },
        });
        return;
      }

      const targetId = String(req.params.id);
      const targetUser = db
        .prepare(`SELECT * FROM users WHERE id = ?`)
        .get(targetId) as UserRecord | undefined;

      if (!targetUser) {
        res.status(404).json({
          error: {code: 'USER_NOT_FOUND', message: 'Target user not found.'},
        });
        return;
      }

      if (
        targetUser.role_name === 'admin' &&
        parsed.data.role !== 'admin' &&
        countActiveAdmins(db) <= 1
      ) {
        res.status(409).json({
          error: {
            code: 'LAST_ADMIN_PROTECTED',
            message: 'Cannot demote the sole remaining active administrator.',
          },
        });
        return;
      }

      const previousRole = targetUser.role_name;
      const now = new Date().toISOString();
      db.prepare(`UPDATE users SET role_name = ?, updated_at = ? WHERE id = ?`).run(
        parsed.data.role,
        now,
        targetUser.id
      );

      const updatedUser = db
        .prepare(`SELECT * FROM users WHERE id = ?`)
        .get(targetUser.id) as unknown as UserRecord;

      recordAuditEvent(db, {
        actorUserId: req.auth!.user.id,
        actorEmail: req.auth!.user.email,
        actorRole: req.auth!.user.role_name,
        action: 'ROLE_UPDATED',
        targetType: 'user',
        targetId: updatedUser.id,
        outcome: 'success',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: {
          targetEmail: updatedUser.email,
          previousRole,
          newRole: updatedUser.role_name,
        },
      });

      res.json({user: toPublicUser(db, updatedUser)});
    }
  );

  router.patch(
    '/users/:id/status',
    requireAuth,
    requirePermission(db, 'users:update_status'),
    (req, res) => {
      const parsed = updateStatusSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: {
            code: 'VALIDATION_ERROR',
            message: 'Invalid account status.',
          },
        });
        return;
      }

      const targetId = String(req.params.id);
      const targetUser = db
        .prepare(`SELECT * FROM users WHERE id = ?`)
        .get(targetId) as UserRecord | undefined;

      if (!targetUser) {
        res.status(404).json({
          error: {code: 'USER_NOT_FOUND', message: 'Target user not found.'},
        });
        return;
      }

      if (targetUser.id === req.auth!.user.id && parsed.data.status === 'suspended') {
        res.status(409).json({
          error: {
            code: 'SELF_SUSPENSION_BLOCKED',
            message: 'Administrators cannot suspend their own active session.',
          },
        });
        return;
      }

      if (
        targetUser.role_name === 'admin' &&
        targetUser.status === 'active' &&
        parsed.data.status === 'suspended' &&
        countActiveAdmins(db) <= 1
      ) {
        res.status(409).json({
          error: {
            code: 'LAST_ADMIN_PROTECTED',
            message: 'Cannot suspend the sole remaining active administrator.',
          },
        });
        return;
      }

      const now = new Date().toISOString();
      db.exec('BEGIN IMMEDIATE');
      try {
        db.prepare(`UPDATE users SET status = ?, updated_at = ? WHERE id = ?`).run(
          parsed.data.status,
          now,
          targetUser.id
        );
        if (parsed.data.status === 'suspended') {
          db.prepare(
            `UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`
          ).run(now, targetUser.id);
        }
        db.exec('COMMIT');
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }

      const updatedUser = db
        .prepare(`SELECT * FROM users WHERE id = ?`)
        .get(targetUser.id) as unknown as UserRecord;

      recordAuditEvent(db, {
        actorUserId: req.auth!.user.id,
        actorEmail: req.auth!.user.email,
        actorRole: req.auth!.user.role_name,
        action: 'USER_STATUS_UPDATED',
        targetType: 'user',
        targetId: updatedUser.id,
        outcome: 'success',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: {
          targetEmail: updatedUser.email,
          newStatus: updatedUser.status,
        },
      });

      res.json({user: toPublicUser(db, updatedUser)});
    }
  );

  router.get('/sessions', requireAuth, requirePermission(db, 'sessions:read'), (_req, res) => {
    const rows = db
      .prepare(
        `SELECT
          rt.id,
          rt.user_id,
          u.email as user_email,
          u.full_name as user_full_name,
          u.role_name as user_role,
          rt.family_id,
          rt.expires_at,
          rt.revoked_at,
          rt.replaced_by_id,
          rt.user_agent,
          rt.ip_address,
          rt.created_at
         FROM refresh_tokens rt
         JOIN users u ON u.id = rt.user_id
         ORDER BY rt.created_at DESC
         LIMIT 100`
      )
      .all();

    res.json({sessions: rows});
  });

  router.post(
    '/sessions/:id/revoke',
    requireAuth,
    requirePermission(db, 'sessions:revoke'),
    (req, res) => {
      const sessionId = String(req.params.id);
      const target = db
        .prepare(`SELECT id, user_id, family_id, revoked_at FROM refresh_tokens WHERE id = ?`)
        .get(sessionId) as
        | {id: string; user_id: string; family_id: string; revoked_at: string | null}
        | undefined;

      if (!target) {
        res.status(404).json({
          error: {code: 'SESSION_NOT_FOUND', message: 'Refresh token session not found.'},
        });
        return;
      }

      const now = new Date().toISOString();
      const result = db
        .prepare(
          `UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`
        )
        .run(now, target.family_id);

      recordAuditEvent(db, {
        actorUserId: req.auth!.user.id,
        actorEmail: req.auth!.user.email,
        actorRole: req.auth!.user.role_name,
        action: 'TOKEN_REVOKED',
        targetType: 'token_family',
        targetId: target.family_id,
        outcome: 'success',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: {sessionId: target.id, revokedCount: result.changes},
      });

      res.json({revoked: true, familyId: target.family_id, revokedCount: Number(result.changes)});
    }
  );

  router.get('/audit-logs', requireAuth, requirePermission(db, 'audit:read'), (req, res) => {
    const outcome = typeof req.query.outcome === 'string' ? req.query.outcome : undefined;
    const action = typeof req.query.action === 'string' ? req.query.action : undefined;
    const search = typeof req.query.search === 'string' ? req.query.search : undefined;
    const limitRaw = typeof req.query.limit === 'string' ? Number.parseInt(req.query.limit, 10) : 100;

    const logs = listAuditLogs(db, {
      outcome,
      action,
      search,
      limit: Number.isFinite(limitRaw) ? limitRaw : 100,
    });

    res.json({logs});
  });

  // Protected microservice demonstration endpoints verifying granular RBAC enforcement
  router.get(
    '/protected/viewer-report',
    requireAuth,
    requirePermission(db, 'orders:read'),
    (req, res) => {
      const counts = db
        .prepare(
          `SELECT
            (SELECT COUNT(*) FROM users) as total_users,
            (SELECT COUNT(*) FROM users WHERE status = 'active') as active_users,
            (SELECT COUNT(*) FROM refresh_tokens WHERE revoked_at IS NULL) as active_sessions`
        )
        .get() as {total_users: number; active_users: number; active_sessions: number};

      res.json({
        resource: 'viewer-report',
        requiredPermission: 'orders:read',
        authorizedAs: {
          email: req.auth!.user.email,
          role: req.auth!.user.role_name,
        },
        summary: {
          registeredAccounts: counts.total_users,
          activeAccounts: counts.active_users,
          activeRefreshFamilies: counts.active_sessions,
          evaluatedAt: new Date().toISOString(),
        },
      });
    }
  );

  router.get(
    '/protected/manager-orders',
    requireAuth,
    requirePermission(db, 'orders:write'),
    (req, res) => {
      res.json({
        resource: 'manager-orders',
        requiredPermission: 'orders:write',
        authorizedAs: {
          email: req.auth!.user.email,
          role: req.auth!.user.role_name,
        },
        queue: [
          {orderCode: 'ORD-2026-881', account: 'Northwind Logistics', status: 'awaiting_approval', totalUnits: 240},
          {orderCode: 'ORD-2026-882', account: 'Meridian Supply Co.', status: 'ready_for_dispatch', totalUnits: 115},
        ],
      });
    }
  );

  router.post(
    '/protected/manager-orders',
    requireAuth,
    requirePermission(db, 'orders:write'),
    (req, res) => {
      const parsed = orderSimulationSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: {
            code: 'VALIDATION_ERROR',
            message: parsed.error.issues[0]?.message ?? 'Invalid order simulation payload.',
          },
        });
        return;
      }

      const orderCode = `ORD-${crypto.randomInt(100000, 999999)}`;
      recordAuditEvent(db, {
        actorUserId: req.auth!.user.id,
        actorEmail: req.auth!.user.email,
        actorRole: req.auth!.user.role_name,
        action: 'ORDER_AUTHORIZATION_TEST',
        targetType: 'order',
        targetId: orderCode,
        outcome: 'success',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: parsed.data,
      });

      res.status(201).json({
        created: true,
        orderCode,
        requiredPermission: 'orders:write',
        authorizedByRole: req.auth!.user.role_name,
        payload: parsed.data,
      });
    }
  );

  router.get(
    '/protected/admin-config',
    requireAuth,
    requirePermission(db, 'config:write'),
    (req, res) => {
      const migrations = db
        .prepare(`SELECT name, applied_at FROM schema_migrations ORDER BY id ASC`)
        .all();

      res.json({
        resource: 'admin-config',
        requiredPermission: 'config:write',
        authorizedAs: {
          email: req.auth!.user.email,
          role: req.auth!.user.role_name,
        },
        policy: {
          jwtAlgorithm: 'HS256',
          issuer: config.jwtIssuer,
          audience: config.jwtAudience,
          accessTokenTtlSeconds: config.accessTokenTtlSeconds,
          refreshTokenTtlSeconds: config.refreshTokenTtlSeconds,
          passwordKdf: 'scrypt (N=16384, r=8, p=1)',
          refreshTokenStorage: 'SHA-256 hashed with family reuse revocation',
        },
        migrations,
      });
    }
  );

  return router;
}
