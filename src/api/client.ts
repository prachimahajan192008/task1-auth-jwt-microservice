import type {ApiErrorPayload} from '../types/auth';

export class MicroserviceError extends Error {
  status: number;
  code: string;
  payload: unknown;

  constructor(status: number, code: string, message: string, payload?: unknown) {
    super(message);
    this.status = status;
    this.code = code;
    this.payload = payload;
  }
}

export interface RawHttpResponse<T = unknown> {
  status: number;
  ok: boolean;
  durationMs: number;
  data: T;
}

export async function apiRequest<T>(
  path: string,
  options?: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    body?: unknown;
    accessToken?: string | null;
  }
): Promise<RawHttpResponse<T>> {
  const startedAt = performance.now();
  const headers: Record<string, string> = {};

  if (options?.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options?.accessToken) {
    headers['Authorization'] = `Bearer ${options.accessToken}`;
  }

  const response = await fetch(path, {
    method: options?.method ?? 'GET',
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const durationMs = Math.round(performance.now() - startedAt);
  const text = await response.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = {raw: text};
  }

  if (!response.ok) {
    const errPayload = (parsed ?? {}) as ApiErrorPayload;
    throw new MicroserviceError(
      response.status,
      errPayload.error?.code ?? 'REQUEST_FAILED',
      errPayload.error?.message ?? `Request failed with HTTP ${response.status}`,
      parsed
    );
  }

  return {
    status: response.status,
    ok: response.ok,
    durationMs,
    data: parsed as T,
  };
}

export async function apiInspect(
  path: string,
  options?: {
    method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
    body?: unknown;
    accessToken?: string | null;
  }
): Promise<RawHttpResponse<unknown>> {
  const startedAt = performance.now();
  const headers: Record<string, string> = {};

  if (options?.body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (options?.accessToken) {
    headers['Authorization'] = `Bearer ${options.accessToken}`;
  }

  const response = await fetch(path, {
    method: options?.method ?? 'GET',
    headers,
    body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
  });

  const durationMs = Math.round(performance.now() - startedAt);
  const text = await response.text();
  let parsed: unknown = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = {raw: text};
  }

  return {
    status: response.status,
    ok: response.ok,
    durationMs,
    data: parsed,
  };
}
