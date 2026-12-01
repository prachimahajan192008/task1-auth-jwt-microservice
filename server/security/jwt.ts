import crypto from 'node:crypto';
import jwt from 'jsonwebtoken';
import type {AppConfig} from '../config.ts';
import type {AccessTokenClaims, RoleName} from '../types.ts';

export interface IssuedAccessToken {
  accessToken: string;
  expiresIn: number;
  expiresAt: string;
  claims: AccessTokenClaims;
}

export function issueAccessToken(
  input: {
    userId: string;
    email: string;
    fullName: string;
    role: RoleName;
    permissions: string[];
  },
  config: AppConfig
): IssuedAccessToken {
  const jti = crypto.randomUUID();
  const payload = {
    sub: input.userId,
    email: input.email,
    fullName: input.fullName,
    role: input.role,
    permissions: input.permissions,
    jti,
    tokenType: 'access' as const,
  };

  const accessToken = jwt.sign(payload, config.jwtSecret, {
    algorithm: 'HS256',
    expiresIn: config.accessTokenTtlSeconds,
    issuer: config.jwtIssuer,
    audience: config.jwtAudience,
  });

  const decoded = jwt.decode(accessToken) as AccessTokenClaims;
  const expiresAt = new Date(decoded.exp * 1000).toISOString();

  return {
    accessToken,
    expiresIn: config.accessTokenTtlSeconds,
    expiresAt,
    claims: decoded,
  };
}

export function verifyAccessToken(token: string, config: AppConfig): AccessTokenClaims {
  const verified = jwt.verify(token, config.jwtSecret, {
    algorithms: ['HS256'],
    issuer: config.jwtIssuer,
    audience: config.jwtAudience,
  });

  if (typeof verified === 'string' || !verified || verified.tokenType !== 'access') {
    throw new Error('INVALID_TOKEN_PAYLOAD');
  }

  return verified as AccessTokenClaims;
}
