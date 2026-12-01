export type RoleName = 'admin' | 'manager' | 'support' | 'viewer';
export type UserStatus = 'active' | 'suspended';
export type AuditOutcome = 'success' | 'denied' | 'failure';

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

export interface AuthSession {
  accessToken: string;
  refreshToken: string;
  tokenType: 'Bearer';
  expiresIn: number;
  expiresAt: string;
  refreshExpiresAt: string;
  refreshTokenId: string;
  familyId: string;
  claims: AccessTokenClaims;
  user: PublicUser;
}

export interface RoleDefinition {
  name: RoleName;
  description: string;
  hierarchyLevel: number;
  permissions: string[];
}

export interface PermissionDefinition {
  key: string;
  description: string;
  resource: string;
  action: string;
}

export interface RefreshSessionRow {
  id: string;
  user_id: string;
  user_email: string;
  user_full_name: string;
  user_role: RoleName;
  family_id: string;
  expires_at: string;
  revoked_at: string | null;
  replaced_by_id: string | null;
  user_agent: string | null;
  ip_address: string | null;
  created_at: string;
}

export interface AuditLogRow {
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

export interface ApiErrorPayload {
  error?: {
    code?: string;
    message?: string;
    requiredPermission?: string;
    currentRole?: string;
    details?: Record<string, string[]>;
  };
}
