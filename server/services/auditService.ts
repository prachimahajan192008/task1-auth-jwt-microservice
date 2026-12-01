import crypto from 'node:crypto';
import type {DatabaseSync} from 'node:sqlite';
import type {AuditLogRecord, AuditOutcome} from '../types.ts';

export interface RecordAuditInput {
  actorUserId?: string | null;
  actorEmail?: string | null;
  actorRole?: string | null;
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  outcome: AuditOutcome;
  httpMethod?: string | null;
  httpPath?: string | null;
  ipAddress?: string | null;
  details?: Record<string, unknown>;
}

export function recordAuditEvent(db: DatabaseSync, input: RecordAuditInput): void {
  const stmt = db.prepare(`
    INSERT INTO audit_logs (
      id, actor_user_id, actor_email, actor_role,
      action, target_type, target_id, outcome,
      http_method, http_path, ip_address, details_json, created_at
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);

  stmt.run(
    crypto.randomUUID(),
    input.actorUserId ?? null,
    input.actorEmail ?? null,
    input.actorRole ?? null,
    input.action,
    input.targetType ?? null,
    input.targetId ?? null,
    input.outcome,
    input.httpMethod ?? null,
    input.httpPath ?? null,
    input.ipAddress ?? null,
    input.details ? JSON.stringify(input.details) : null,
    new Date().toISOString()
  );
}

export interface AuditFilterOptions {
  outcome?: string;
  action?: string;
  search?: string;
  limit?: number;
}

export function listAuditLogs(db: DatabaseSync, filters: AuditFilterOptions): AuditLogRecord[] {
  const clauses: string[] = [];
  const params: Array<string | number> = [];

  if (filters.outcome && filters.outcome !== 'all') {
    clauses.push('outcome = ?');
    params.push(filters.outcome);
  }

  if (filters.action && filters.action !== 'all') {
    clauses.push('action = ?');
    params.push(filters.action);
  }

  if (filters.search && filters.search.trim().length > 0) {
    const pattern = `%${filters.search.trim().toLowerCase()}%`;
    clauses.push(
      `(LOWER(COALESCE(actor_email, '')) LIKE ? OR LOWER(action) LIKE ? OR LOWER(COALESCE(http_path, '')) LIKE ?)`
    );
    params.push(pattern, pattern, pattern);
  }

  const whereSql = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
  const safeLimit = Math.min(Math.max(filters.limit ?? 100, 1), 200);
  params.push(safeLimit);

  const stmt = db.prepare(`
    SELECT * FROM audit_logs
    ${whereSql}
    ORDER BY created_at DESC
    LIMIT ?
  `);

  return stmt.all(...params) as unknown as AuditLogRecord[];
}
