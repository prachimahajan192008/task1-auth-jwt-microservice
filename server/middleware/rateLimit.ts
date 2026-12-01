import type {NextFunction, Request, Response} from 'express';
import {getClientIp} from './authMiddleware.ts';

interface RateBucket {
  count: number;
  resetAt: number;
}

export function createRateLimiter(options: {windowMs: number; maxRequests: number; keyPrefix: string}) {
  const buckets = new Map<string, RateBucket>();

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    for (const [key, bucket] of buckets.entries()) {
      if (bucket.resetAt <= now) {
        buckets.delete(key);
      }
    }
  }, options.windowMs);
  cleanupTimer.unref();

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    const key = `${options.keyPrefix}:${getClientIp(req)}`;
    const existing = buckets.get(key);

    if (!existing || existing.resetAt <= now) {
      buckets.set(key, {count: 1, resetAt: now + options.windowMs});
      next();
      return;
    }

    if (existing.count >= options.maxRequests) {
      const retryAfterSeconds = Math.ceil((existing.resetAt - now) / 1000);
      res.setHeader('Retry-After', String(retryAfterSeconds));
      res.status(429).json({
        error: {
          code: 'RATE_LIMITED',
          message: 'Too many authentication attempts. Please wait and try again.',
          retryAfterSeconds,
        },
      });
      return;
    }

    existing.count += 1;
    next();
  };
}
