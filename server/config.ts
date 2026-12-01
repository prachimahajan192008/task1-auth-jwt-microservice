import crypto from 'node:crypto';
import path from 'node:path';

export interface AppConfig {
  port: number;
  dbPath: string;
  jwtSecret: string;
  jwtIssuer: string;
  jwtAudience: string;
  accessTokenTtlSeconds: number;
  refreshTokenTtlSeconds: number;
  nodeEnv: string;
}

let cachedEphemeralSecret: string | null = null;

function resolveJwtSecret(): string {
  const configured = process.env.JWT_SECRET?.trim();
  if (configured && configured.length >= 16) {
    return configured;
  }
  if (!cachedEphemeralSecret) {
    cachedEphemeralSecret = crypto.randomBytes(32).toString('hex');
  }
  return cachedEphemeralSecret;
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

export function getConfig(overrides?: Partial<AppConfig>): AppConfig {
  const dbPathRaw = overrides?.dbPath ?? process.env.DB_PATH ?? './data/auth_microservice.db';
  const dbPath = dbPathRaw === ':memory:' ? ':memory:' : path.resolve(process.cwd(), dbPathRaw);

  return {
    port: overrides?.port ?? parsePositiveInt(process.env.PORT, 3000),
    dbPath,
    jwtSecret: overrides?.jwtSecret ?? resolveJwtSecret(),
    jwtIssuer: overrides?.jwtIssuer ?? 'authcore-microservice',
    jwtAudience: overrides?.jwtAudience ?? 'authcore-clients',
    accessTokenTtlSeconds:
      overrides?.accessTokenTtlSeconds ??
      parsePositiveInt(process.env.ACCESS_TOKEN_TTL_SECONDS, 900),
    refreshTokenTtlSeconds:
      overrides?.refreshTokenTtlSeconds ??
      parsePositiveInt(process.env.REFRESH_TOKEN_TTL_SECONDS, 604800),
    nodeEnv: overrides?.nodeEnv ?? process.env.NODE_ENV ?? 'development',
  };
}
