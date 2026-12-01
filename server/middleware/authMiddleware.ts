import type {NextFunction, Request, Response} from 'express';
import type {DatabaseSync} from 'node:sqlite';
import type {AppConfig} from '../config.ts';
import {verifyAccessToken} from '../security/jwt.ts';
import {recordAuditEvent} from '../services/auditService.ts';
import {getPermissionsForRole} from '../services/rbacService.ts';
import type {AccessTokenClaims, RoleName, UserRecord} from '../types.ts';

export interface AuthContext {
  user: UserRecord;
  permissions: string[];
  claims: AccessTokenClaims;
}

declare global {
  namespace Express {
    interface Request {
      auth?: AuthContext;
    }
  }
}

export function getClientIp(req: Request): string {
  const forwarded = req.headers['x-forwarded-for'];
  if (typeof forwarded === 'string' && forwarded.trim().length > 0) {
    return forwarded.split(',')[0].trim();
  }
  return req.socket.remoteAddress ?? 'unknown';
}

export function authenticateJwt(db: DatabaseSync, config: AppConfig) {
  return (req: Request, res: Response, next: NextFunction): void => {
    const authHeader = req.headers.authorization;
    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      res.status(401).json({
        error: {
          code: 'UNAUTHORIZED',
          message: 'Missing or malformed Authorization Bearer token.',
        },
      });
      return;
    }

    const token = authHeader.slice('Bearer '.length).trim();
    if (!token) {
      res.status(401).json({
        error: {
          code: 'UNAUTHORIZED',
          message: 'Empty Bearer token provided.',
        },
      });
      return;
    }

    let claims: AccessTokenClaims;
    try {
      claims = verifyAccessToken(token, config);
    } catch (err) {
      const isExpired = err instanceof Error && err.name === 'TokenExpiredError';
      res.status(401).json({
        error: {
          code: isExpired ? 'TOKEN_EXPIRED' : 'INVALID_TOKEN',
          message: isExpired
            ? 'Access token has expired. Use your refresh token to obtain a new access token.'
            : 'Access token signature or claims could not be verified.',
        },
      });
      return;
    }

    const user = db.prepare(`SELECT * FROM users WHERE id = ?`).get(claims.sub) as
      | UserRecord
      | undefined;

    if (!user) {
      res.status(401).json({
        error: {
          code: 'USER_NOT_FOUND',
          message: 'Authenticated subject no longer exists.',
        },
      });
      return;
    }

    if (user.status !== 'active') {
      recordAuditEvent(db, {
        actorUserId: user.id,
        actorEmail: user.email,
        actorRole: user.role_name,
        action: 'ACCESS_DENIED',
        targetType: 'endpoint',
        targetId: req.originalUrl,
        outcome: 'denied',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: {reason: 'account_suspended'},
      });

      res.status(403).json({
        error: {
          code: 'ACCOUNT_SUSPENDED',
          message: 'Your account has been suspended by an administrator.',
        },
      });
      return;
    }

    const permissions = getPermissionsForRole(db, user.role_name);
    req.auth = {user, permissions, claims};
    next();
  };
}

export function requirePermission(db: DatabaseSync, permissionKey: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.auth) {
      res.status(401).json({
        error: {
          code: 'UNAUTHORIZED',
          message: 'Authentication required.',
        },
      });
      return;
    }

    if (!req.auth.permissions.includes(permissionKey)) {
      recordAuditEvent(db, {
        actorUserId: req.auth.user.id,
        actorEmail: req.auth.user.email,
        actorRole: req.auth.user.role_name,
        action: 'ACCESS_DENIED',
        targetType: 'permission',
        targetId: permissionKey,
        outcome: 'denied',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: {
          requiredPermission: permissionKey,
          userRole: req.auth.user.role_name,
        },
      });

      res.status(403).json({
        error: {
          code: 'FORBIDDEN',
          message: `Role '${req.auth.user.role_name}' lacks required permission '${permissionKey}'.`,
          requiredPermission: permissionKey,
          currentRole: req.auth.user.role_name,
        },
      });
      return;
    }

    next();
  };
}

export function requireRole(db: DatabaseSync, allowedRoles: RoleName[]) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!req.auth) {
      res.status(401).json({
        error: {
          code: 'UNAUTHORIZED',
          message: 'Authentication required.',
        },
      });
      return;
    }

    if (!allowedRoles.includes(req.auth.user.role_name)) {
      recordAuditEvent(db, {
        actorUserId: req.auth.user.id,
        actorEmail: req.auth.user.email,
        actorRole: req.auth.user.role_name,
        action: 'ACCESS_DENIED',
        targetType: 'role',
        targetId: allowedRoles.join(','),
        outcome: 'denied',
        httpMethod: req.method,
        httpPath: req.originalUrl,
        ipAddress: getClientIp(req),
        details: {
          allowedRoles,
          currentRole: req.auth.user.role_name,
        },
      });

      res.status(403).json({
        error: {
          code: 'FORBIDDEN',
          message: `Access restricted to roles: ${allowedRoles.join(', ')}.`,
          allowedRoles,
          currentRole: req.auth.user.role_name,
        },
      });
      return;
    }

    next();
  };
}
