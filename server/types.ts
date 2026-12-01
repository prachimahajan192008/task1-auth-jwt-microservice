export const ROLE_NAMES = ['admin', 'manager', 'support', 'viewer'] as const;
export type RoleName = (typeof ROLE_NAMES)[number];

export const USER_STATUSES = ['active', 'suspended'] as const;
export type UserStatus = (typeof USER_STATUSES)[number];

export const AUDIT_OUTCOMES = ['success', 'denied', 'failure'] as const;
export type AuditOutcome = (typeof AUDIT_OUTCOMES)[number];

export interface UserRecord {
  id: string;
  full_name: string;
  email: string;
  password_hash: string;
  role_name: RoleName;
  status: UserStatus;
  created_at: string;
  updated_at: string;
  last_login_at: string | null;
}

export interface PublicUser {
  id: string;
  fullName: string;
  email: string;
  role: RoleName;
  status: UserStatus;
  permissions: string[];
  createdAt: string;
  updatedAt: string;
  lastLoginAt: string | null;
}

export interface RoleDefinition {
  name: RoleName;
  description: string;
  hierarchyLevel: number;
  permissions: string[];
}

export interface RefreshTokenRecord {
  id: string;
  user_id: string;
  family_id: string;
  token_hash: string;
  expires_at: string;
  revoked_at: string | null;
  replaced_by_id: string | null;
  user_agent: string | null;
  ip_address: string | null;
  created_at: string;
}

export interface AccessTokenClaims {
  sub: string;
  email: string;
  fullName: string;
  role: RoleName;
  permissions: string[];
  jti: string;
  tokenType: 'access';
  iat: number;
  exp: number;
  iss: string;
  aud: string;
}

export interface AuditLogRecord {
  id: string;
  actor_user_id: string | null;
  actor_email: string | null;
  actor_role: string | null;
  action: string;
  target_type: string | null;
  target_id: string | null;
  outcome: AuditOutcome;
  http_method: string | null;
  http_path: string | null;
  ip_address: string | null;
  details_json: string | null;
  created_at: string;
}
