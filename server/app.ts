import express, {type NextFunction, type Request, type Response} from 'express';
import type {DatabaseSync} from 'node:sqlite';
import {getConfig, type AppConfig} from './config.ts';
import {createDatabase} from './db/index.ts';
import {createAdminRoutes} from './routes/adminRoutes.ts';
import {createAuthRoutes} from './routes/authRoutes.ts';

export interface AppInstance {
  app: express.Express;
  db: DatabaseSync;
  config: AppConfig;
  appliedMigrations: string[];
}

export function createMicroserviceApp(options?: {
  configOverrides?: Partial<AppConfig>;
  disableRateLimit?: boolean;
}): AppInstance {
  const config = getConfig(options?.configOverrides);
  const {db, appliedMigrations} = createDatabase(config.dbPath);
  const app = express();

  app.set('trust proxy', 1);
  app.disable('x-powered-by');

  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
    res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
    next();
  });

  app.use(express.json({limit: '100kb'}));

  app.get('/api/health', (_req, res) => {
    const migrations = db
      .prepare(`SELECT name, applied_at FROM schema_migrations ORDER BY id ASC`)
      .all();

    res.json({
      status: 'ok',
      service: 'authcore-rbac-jwt-microservice',
      migrationsCount: migrations.length,
      timestamp: new Date().toISOString(),
    });
  });

  app.use('/api/auth', createAuthRoutes(db, config, {disableRateLimit: options?.disableRateLimit}));
  app.use('/api', createAdminRoutes(db, config));

  app.use('/api', (_req, res) => {
    res.status(404).json({
      error: {
        code: 'ENDPOINT_NOT_FOUND',
        message: 'Requested microservice endpoint does not exist.',
      },
    });
  });

  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    if (err instanceof SyntaxError && 'status' in err) {
      res.status(400).json({
        error: {
          code: 'MALFORMED_JSON',
          message: 'Request body contains invalid JSON syntax.',
        },
      });
      return;
    }

    console.error('[microservice-error]', err);
    res.status(500).json({
      error: {
        code: 'INTERNAL_SERVER_ERROR',
        message: 'An unexpected server error occurred.',
      },
    });
  });

  return {app, db, config, appliedMigrations};
}
