import crypto from 'node:crypto';
import {Router} from 'express';
import type {DatabaseSync} from 'node:sqlite';
import {z} from 'zod';
import type {AppConfig} from '../config.ts';
import {authenticateJwt, getClientIp} from '../middleware/authMiddleware.ts';
import {createRateLimiter} from '../middleware/rateLimit.ts';
import {
  generateOpaqueToken,
  hashPassword,
  hashToken,
  verifyPassword,
} from '../security/crypto.ts';
import {issueAccessToken} from '../security/jwt.ts';
import {recordAuditEvent} from '../services/auditService.ts';
import {
  countAllAdmins,
  getPermissionsForRole,
  toPublicUser,
} from '../services/rbacService.ts';
import {ROLE_NAMES, type RefreshTokenRecord, type UserRecord} from '../types.ts';

const passwordSchema = z
  .string()
  .min(8, 'Password must be at least 8 characters long')
  .max(128, 'Password must not exceed 128 characters')
  .regex(/[A-Za-z]/, 'Password must contain at least one letter')
  .regex(/[0-9]/, 'Password must contain at least one number');

const registerSchema = z.object({
  fullName: z.string().trim().min(2, 'Full name is required').max(100),
  email: z.string().trim().email('Valid email address is required').max(254),
  password: passwordSchema,
});

const loginSchema = z.object({
  email: z.string().trim().email('Valid email address is required'),
  password: z.string().min(1, 'Password is required').max(128),
});

const refreshSchema = z.object({
  refreshToken: z.string().min(16, 'Refresh token is required').max(512),
});

// Precomputed valid scrypt format dummy hash for constant-time missing-user login checks
const DUMMY_PASSWORD_HASH =
  'scrypt$16384$8$1$00000000000000000000000000000000$' + '00'.repeat(64);

function issueSessionTokens(
  db: DatabaseSync,
  config: AppConfig,
  user: UserRecord,
  meta: {ipAddress: string; userAgent: string | null; familyId?: string}
) {
  const permissions = getPermissionsForRole(db, user.role_name);
  const access = issueAccessToken(
    {
      userId: user.id,
      email: user.email,
      fullName: user.full_name,
      role: user.role_name,
      permissions,
    },
    config
  );

  const rawRefreshToken = generateOpaqueToken();
  const refreshId = crypto.randomUUID();
  const familyId = meta.familyId ?? crypto.randomUUID();
  const now = new Date();
  const expiresAt = new Date(now.getTime() + config.refreshTokenTtlSeconds * 1000);

  db.prepare(
    `INSERT INTO refresh_tokens (
      id, user_id, family_id, token_hash, expires_at, revoked_at, replaced_by_id, user_agent, ip_address, created_at
    ) VALUES (?, ?, ?, ?, ?, NULL, NULL, ?, ?, ?)`
  ).run(
    refreshId,
    user.id,
    familyId,
    hashToken(rawRefreshToken),
    expiresAt.toISOString(),
    meta.userAgent,
    meta.ipAddress,
    now.toISOString()
  );

  return {
    accessToken: access.accessToken,
    refreshToken: rawRefreshToken,
    tokenType: 'Bearer' as const,
    expiresIn: access.expiresIn,
    expiresAt: access.expiresAt,
    refreshExpiresAt: expiresAt.toISOString(),
    refreshTokenId: refreshId,
    familyId,
    claims: access.claims,
    user: toPublicUser(db, user),
  };
}

export function createAuthRoutes(
  db: DatabaseSync,
  config: AppConfig,
  options?: {disableRateLimit?: boolean}
): Router {
  const router = Router();
  const authLimiter = options?.disableRateLimit
    ? (_req: unknown, _res: unknown, next: () => void) => next()
    : createRateLimiter({windowMs: 60_000, maxRequests: 30, keyPrefix: 'auth'});

  router.get('/bootstrap-status', (_req, res) => {
    const adminCount = countAllAdmins(db);
    res.json({
      bootstrapRequired: adminCount === 0,
      roles: ROLE_NAMES,
    });
  });

  router.post('/bootstrap-admin', authLimiter, async (req, res, next) => {
    try {
      const parsed = registerSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: {
            code: 'VALIDATION_ERROR',
            message: parsed.error.issues[0]?.message ?? 'Invalid input payload.',
            details: parsed.error.flatten().fieldErrors,
          },
        });
        return;
      }

      const normalizedEmail = parsed.data.email.toLowerCase();
      const passwordHash = await hashPassword(parsed.data.password);
      const now = new Date().toISOString();
      const userId = crypto.randomUUID();

      db.exec('BEGIN IMMEDIATE');
      try {
        const existingAdminCount = countAllAdmins(db);
        if (existingAdminCount > 0) {
          db.exec('ROLLBACK');
          res.status(409).json({
            error: {
              code: 'BOOTSTRAP_LOCKED',
              message: 'Initial administrator account has already been claimed.',
            },
          });
          return;
        }

        const existingUser = db
          .prepare(`SELECT id FROM users WHERE email = ?`)
          .get(normalizedEmail) as {id: string} | undefined;
        if (existingUser) {
          db.exec('ROLLBACK');
          res.status(409).json({
            error: {
              code: 'EMAIL_IN_USE',
              message: 'An account with this email already exists.',
            },
          });
          return;
        }

        db.prepare(
          `INSERT INTO users (id, full_name, email, password_hash, role_name, status, created_at, updated_at, last_login_at)
           VALUES (?, ?, ?, ?, 'admin', 'active', ?, ?, ?)`
        ).run(userId, parsed.data.fullName, normalizedEmail, passwordHash, now, now, now);

        db.exec('COMMIT');
      } catch (err) {
        db.exec('ROLLBACK');
        throw err;
      }

      const createdUser = db
        .prepare(`SELECT * FROM users WHERE id = ?`)
        .get(userId) as unknown as UserRecord;

      const session = issueSessionTokens(db, config, createdUser, {
        ipAddress: getClientIp(req),
        userAgent: req.get('user-agent') ?? null,
      });

      recordAuditEvent(db, {
        actorUserId: createdUser.id,
        actorEmail: createdUser.email,
        actorRole: createdUser.role_name,
        action: 'ADMIN_BOOTSTRAPPED',
        targetType: 'user',
        targetId: createdUser.id,
        outcome: 'success',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: {familyId: session.familyId},
      });

      res.status(201).json(session);
    } catch (err) {
      next(err);
    }
  });

  router.post('/register', authLimiter, async (req, res, next) => {
    try {
      const parsed = registerSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: {
            code: 'VALIDATION_ERROR',
            message: parsed.error.issues[0]?.message ?? 'Invalid registration payload.',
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
            message: 'An account with this email address is already registered.',
          },
        });
        return;
      }

      const passwordHash = await hashPassword(parsed.data.password);
      const now = new Date().toISOString();
      const userId = crypto.randomUUID();

      // Self-registration always assigns least-privilege 'viewer' role
      db.prepare(
        `INSERT INTO users (id, full_name, email, password_hash, role_name, status, created_at, updated_at, last_login_at)
         VALUES (?, ?, ?, ?, 'viewer', 'active', ?, ?, ?)`
      ).run(userId, parsed.data.fullName, normalizedEmail, passwordHash, now, now, now);

      const createdUser = db
        .prepare(`SELECT * FROM users WHERE id = ?`)
        .get(userId) as unknown as UserRecord;

      const session = issueSessionTokens(db, config, createdUser, {
        ipAddress: getClientIp(req),
        userAgent: req.get('user-agent') ?? null,
      });

      recordAuditEvent(db, {
        actorUserId: createdUser.id,
        actorEmail: createdUser.email,
        actorRole: createdUser.role_name,
        action: 'REGISTER',
        targetType: 'user',
        targetId: createdUser.id,
        outcome: 'success',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: {assignedRole: 'viewer', familyId: session.familyId},
      });

      res.status(201).json(session);
    } catch (err) {
      next(err);
    }
  });

  router.post('/login', authLimiter, async (req, res, next) => {
    try {
      const parsed = loginSchema.safeParse(req.body);
      if (!parsed.success) {
        res.status(400).json({
          error: {
            code: 'VALIDATION_ERROR',
            message: parsed.error.issues[0]?.message ?? 'Email and password are required.',
            details: parsed.error.flatten().fieldErrors,
          },
        });
        return;
      }

      const normalizedEmail = parsed.data.email.toLowerCase();
      const ipAddress = getClientIp(req);
      const user = db
        .prepare(`SELECT * FROM users WHERE email = ?`)
        .get(normalizedEmail) as UserRecord | undefined;

      if (!user) {
        await verifyPassword(parsed.data.password, DUMMY_PASSWORD_HASH);
        recordAuditEvent(db, {
          actorEmail: normalizedEmail,
          action: 'LOGIN_FAILED',
          targetType: 'auth',
          outcome: 'failure',
          httpMethod: req.method,
          httpPath: req.originalUrl,
          ipAddress,
          details: {reason: 'invalid_credentials'},
        });

        res.status(401).json({
          error: {
            code: 'INVALID_CREDENTIALS',
            message: 'Invalid email or password.',
          },
        });
        return;
      }

      const passwordMatches = await verifyPassword(parsed.data.password, user.password_hash);
      if (!passwordMatches) {
        recordAuditEvent(db, {
          actorUserId: user.id,
          actorEmail: user.email,
          actorRole: user.role_name,
          action: 'LOGIN_FAILED',
          targetType: 'user',
          targetId: user.id,
          outcome: 'failure',
          httpMethod: req.method,
          httpPath: req.originalUrl,
          ipAddress,
          details: {reason: 'invalid_password'},
        });

        res.status(401).json({
          error: {
            code: 'INVALID_CREDENTIALS',
            message: 'Invalid email or password.',
          },
        });
        return;
      }

      if (user.status !== 'active') {
        recordAuditEvent(db, {
          actorUserId: user.id,
          actorEmail: user.email,
          actorRole: user.role_name,
          action: 'LOGIN_FAILED',
          targetType: 'user',
          targetId: user.id,
          outcome: 'denied',
          httpMethod: req.method,
          httpPath: req.originalUrl,
          ipAddress,
          details: {reason: 'account_suspended'},
        });

        res.status(403).json({
          error: {
            code: 'ACCOUNT_SUSPENDED',
            message: 'Account is suspended. Contact an administrator.',
          },
        });
        return;
      }

      const now = new Date().toISOString();
      db.prepare(`UPDATE users SET last_login_at = ?, updated_at = ? WHERE id = ?`).run(
        now,
        now,
        user.id
      );
      const updatedUser = db
        .prepare(`SELECT * FROM users WHERE id = ?`)
        .get(user.id) as unknown as UserRecord;

      const session = issueSessionTokens(db, config, updatedUser, {
        ipAddress,
        userAgent: req.get('user-agent') ?? null,
      });

      recordAuditEvent(db, {
        actorUserId: updatedUser.id,
        actorEmail: updatedUser.email,
        actorRole: updatedUser.role_name,
        action: 'LOGIN_SUCCESS',
        targetType: 'session',
        targetId: session.refreshTokenId,
        outcome: 'success',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress,
        details: {familyId: session.familyId},
      });

      res.json(session);
    } catch (err) {
      next(err);
    }
  });

  router.post('/refresh', (req, res) => {
    const parsed = refreshSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: {
          code: 'VALIDATION_ERROR',
          message: parsed.error.issues[0]?.message ?? 'Refresh token is required.',
        },
      });
      return;
    }

    const tokenHash = hashToken(parsed.data.refreshToken);
    const existing = db
      .prepare(`SELECT * FROM refresh_tokens WHERE token_hash = ?`)
      .get(tokenHash) as RefreshTokenRecord | undefined;

    if (!existing) {
      res.status(401).json({
        error: {
          code: 'INVALID_REFRESH_TOKEN',
          message: 'Refresh token is invalid or unrecognized.',
        },
      });
      return;
    }

    const user = db
      .prepare(`SELECT * FROM users WHERE id = ?`)
      .get(existing.user_id) as UserRecord | undefined;

    if (!user || user.status !== 'active') {
      res.status(403).json({
        error: {
          code: 'ACCOUNT_SUSPENDED',
          message: 'Account is inactive or suspended.',
        },
      });
      return;
    }

    const ipAddress = getClientIp(req);
    const nowIso = new Date().toISOString();

    // Reuse detection: if an already-rotated/revoked refresh token is replayed, revoke the entire family
    if (existing.revoked_at !== null) {
      db.prepare(
        `UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`
      ).run(nowIso, existing.family_id);

      recordAuditEvent(db, {
        actorUserId: user.id,
        actorEmail: user.email,
        actorRole: user.role_name,
        action: 'TOKEN_REUSE_DETECTED',
        targetType: 'token_family',
        targetId: existing.family_id,
        outcome: 'denied',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress,
        details: {replayedTokenId: existing.id},
      });

      res.status(401).json({
        error: {
          code: 'TOKEN_REUSE_DETECTED',
          message: 'Refresh token reuse detected. Session family has been revoked for security.',
        },
      });
      return;
    }

    if (new Date(existing.expires_at).getTime() <= Date.now()) {
      res.status(401).json({
        error: {
          code: 'REFRESH_TOKEN_EXPIRED',
          message: 'Refresh token has expired. Please sign in again.',
        },
      });
      return;
    }

    let rotatedSession: ReturnType<typeof issueSessionTokens>;
    db.exec('BEGIN IMMEDIATE');
    try {
      rotatedSession = issueSessionTokens(db, config, user, {
        ipAddress,
        userAgent: req.get('user-agent') ?? null,
        familyId: existing.family_id,
      });

      db.prepare(
        `UPDATE refresh_tokens SET revoked_at = ?, replaced_by_id = ? WHERE id = ?`
      ).run(nowIso, rotatedSession.refreshTokenId, existing.id);

      db.exec('COMMIT');
    } catch (err) {
      db.exec('ROLLBACK');
      throw err;
    }

    recordAuditEvent(db, {
      actorUserId: user.id,
      actorEmail: user.email,
      actorRole: user.role_name,
      action: 'TOKEN_REFRESH',
      targetType: 'session',
      targetId: rotatedSession.refreshTokenId,
      outcome: 'success',
      httpMethod: req.method,
      httpPath: req.originalUrl,
      ipAddress,
      details: {
        previousTokenId: existing.id,
        familyId: existing.family_id,
      },
    });

    res.json(rotatedSession);
  });

  router.post('/logout', (req, res) => {
    const parsed = refreshSchema.safeParse(req.body);
    if (!parsed.success) {
      res.status(400).json({
        error: {
          code: 'VALIDATION_ERROR',
          message: 'refreshToken is required to revoke a session.',
        },
      });
      return;
    }

    const tokenHash = hashToken(parsed.data.refreshToken);
    const existing = db
      .prepare(`SELECT * FROM refresh_tokens WHERE token_hash = ?`)
      .get(tokenHash) as RefreshTokenRecord | undefined;

    if (existing && existing.revoked_at === null) {
      const nowIso = new Date().toISOString();
      db.prepare(
        `UPDATE refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`
      ).run(nowIso, existing.family_id);

      const user = db
        .prepare(`SELECT id, email, role_name FROM users WHERE id = ?`)
        .get(existing.user_id) as {id: string; email: string; role_name: string} | undefined;

      recordAuditEvent(db, {
        actorUserId: user?.id ?? null,
        actorEmail: user?.email ?? null,
        actorRole: user?.role_name ?? null,
        action: 'LOGOUT',
        targetType: 'token_family',
        targetId: existing.family_id,
        outcome: 'success',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
      });
    }

    res.json({revoked: true});
  });

  router.post('/logout-all', authenticateJwt(db, config), (req, res) => {
    const auth = req.auth!;
    const nowIso = new Date().toISOString();
    const result = db
      .prepare(
        `UPDATE refresh_tokens SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL`
      )
      .run(nowIso, auth.user.id);

    recordAuditEvent(db, {
      actorUserId: auth.user.id,
      actorEmail: auth.user.email,
      actorRole: auth.user.role_name,
      action: 'LOGOUT_ALL',
      targetType: 'user',
      targetId: auth.user.id,
      outcome: 'success',
      httpMethod: req.method,
      httpPath: req.originalUrl,
      ipAddress: getClientIp(req),
      details: {revokedCount: result.changes},
    });

    res.json({revokedCount: Number(result.changes)});
  });

  router.get('/me', authenticateJwt(db, config), (req, res) => {
    const auth = req.auth!;
    res.json({
      user: toPublicUser(db, auth.user),
      claims: auth.claims,
      livePermissions: auth.permissions,
    });
  });

  return router;
}
