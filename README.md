# AuthCore — Role-Based User Authentication & JWT Microservice

A self-contained, full-stack **Role-Based User Authentication & JWT Microservice** built with **Node.js 22**, **Express**, **TypeScript**, **SQLite (`node:sqlite`)** with versioned migrations, and a **React + Tailwind CSS** governance console.

Designed to run completely standalone with **zero external APIs, zero third-party auth providers, and zero hardcoded tokens or secrets**.

**Live Web Application:** [https://task1-auth-jwt-microservice.vercel.app](https://task1-auth-jwt-microservice.vercel.app)

---

## Key Features

- **First-Run Admin Bootstrap (`POST /api/auth/bootstrap-admin`)**: Atomically provisions the initial `admin` account inside an exclusive SQLite transaction (`BEGIN IMMEDIATE`) and permanently locks itself once an administrator exists.
- **Least-Privilege Registration (`POST /api/auth/register`)**: Public sign-ups are strictly assigned the `viewer` role server-side, ignoring any client-supplied role parameters.
- **Salted `scrypt` Password Hashing**: Per-user 16-byte random salt with `crypto.scrypt` (`N=16384, r=8, p=1`) and constant-time comparison (`crypto.timingSafeEqual`).
- **HS256 JWT Access Tokens**: Short-lived signed Bearer tokens carrying `sub`, `email`, `fullName`, `role`, `permissions`, `jti`, `iss`, and `aud`. Held exclusively in React JS memory (never written to `localStorage` or `sessionStorage`).
- **Stateful Refresh Token Rotation & Reuse Detection**: Opaque 48-byte refresh tokens are stored as SHA-256 digests in SQLite and grouped by `family_id`. Replaying an already-rotated refresh token triggers `401 TOKEN_REUSE_DETECTED` and revokes the entire token family.
- **4-Tier Granular RBAC Matrix**: Middleware checks both JWT validity and live database account status/role permissions on every request across 4 roles (`admin`, `manager`, `support`, `viewer`) and 12 permissions.
- **Immutable Security Audit Ledger**: Persists `ADMIN_BOOTSTRAPPED`, `REGISTER`, `LOGIN_SUCCESS`, `LOGIN_FAILED`, `TOKEN_REFRESH`, `TOKEN_REUSE_DETECTED`, `TOKEN_REVOKED`, `ROLE_UPDATED`, `USER_STATUS_UPDATED`, and `ACCESS_DENIED` events.
- **Interactive Governance Console**: Includes a Token & Session Inspector, Live RBAC Endpoint Simulator, User & Role Directory, Active Refresh Session Manager, and Filterable Audit Ledger.

---

## Architecture Overview

```text
+------------------------------------------------------------------+
| React Governance Console (Vite + Tailwind CSS)                   |
| - In-memory Bearer JWT & Refresh Token state                     |
| - Auth Gate (Admin Claim / Sign In / Register)                   |
| - Token Inspector · RBAC Simulator · Users · Sessions · Audit    |
+------------------------------------------------------------------+
                                |
                    Authorization: Bearer <JWT>
                                v
+------------------------------------------------------------------+
| Express Microservice (server.ts -> server/app.ts)                |
| - Rate Limiter (sliding window on auth endpoints)                |
| - authenticateJwt() -> verifies HS256 + live DB active status    |
| - requirePermission() -> enforces 12-permission RBAC matrix      |
| - Zod Schema Validation & Standardized JSON Error Envelope       |
+------------------------------------------------------------------+
                                |
                    Prepared SQL Statements
                                v
+------------------------------------------------------------------+
| SQLite Database (node:sqlite, WAL mode, Foreign Keys ON)         |
| - schema_migrations  - users            - roles                  |
| - permissions        - role_permissions - refresh_tokens         |
| - audit_logs                                                     |
+------------------------------------------------------------------+
```

---

## Role-Based Access Control (RBAC) Matrix

| Role | Level | Assigned Permissions | Intended Scope |
| :--- | :--- | :--- | :--- |
| `admin` | `100` | All 12 permissions (`users:*`, `roles:read`, `sessions:*`, `audit:read`, `orders:*`, `config:*`) | Full identity governance, role assignment, session revocation, and policy inspection |
| `manager` | `70` | `users:read`, `roles:read`, `sessions:read`, `audit:read`, `orders:read`, `orders:write`, `config:read` | Operational leadership, order approvals, and audit log review |
| `support` | `40` | `users:read`, `roles:read`, `sessions:read`, `orders:read` | Read-only identity, session troubleshooting, and order status checks |
| `viewer` | `10` | `roles:read`, `orders:read` | Default self-registration role with personal profile and summary report access |

---

## Database Schema & Migrations

Migrations run automatically on server startup via `server/db/migrations.ts` and are recorded in `schema_migrations`:

1. `001_initial_schema`: Creates `roles`, `permissions`, `role_permissions`, `users`, `refresh_tokens`, `audit_logs`, and performance indexes.
2. `002_seed_rbac_matrix`: Seeds the 4 roles, 12 permissions, and role-permission bindings.

---

## REST API Reference

| Method | Endpoint | Auth | Permission Required | Description |
| :--- | :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | — | Health check and applied migration count |
| `GET` | `/api/auth/bootstrap-status` | Public | — | Checks if initial admin setup is required |
| `POST` | `/api/auth/bootstrap-admin` | Public | — | One-time atomic creation of initial `admin` |
| `POST` | `/api/auth/register` | Public | — | Creates a `viewer` user and issues tokens |
| `POST` | `/api/auth/login` | Public | — | Authenticates credentials and opens session family |
| `POST` | `/api/auth/refresh` | Refresh Token | — | Rotates refresh token with reuse detection |
| `POST` | `/api/auth/logout` | Refresh Token | — | Revokes the active refresh token family |
| `POST` | `/api/auth/logout-all` | Bearer JWT | Authenticated | Revokes all active sessions for current user |
| `GET` | `/api/auth/me` | Bearer JWT | Authenticated | Returns live profile, permissions, and JWT claims |
| `GET` | `/api/roles` | Bearer JWT | `roles:read` | Lists RBAC roles and permission definitions |
| `GET` | `/api/users` | Bearer JWT | `users:read` | Lists user directory (excludes password hashes) |
| `POST` | `/api/users` | Bearer JWT | `users:create` | Provisions user with explicit role |
| `PATCH` | `/api/users/:id/role` | Bearer JWT | `users:update_role` | Updates role with last-admin protection |
| `PATCH` | `/api/users/:id/status` | Bearer JWT | `users:update_status` | Activates or suspends user (revokes active sessions) |
| `GET` | `/api/sessions` | Bearer JWT | `sessions:read` | Lists active and revoked refresh token families |
| `POST` | `/api/sessions/:id/revoke` | Bearer JWT | `sessions:revoke` | Revokes a refresh token family |
| `GET` | `/api/audit-logs` | Bearer JWT | `audit:read` | Queries audit trail by outcome, action, or search |
| `GET` | `/api/protected/viewer-report` | Bearer JWT | `orders:read` | Protected report endpoint for all authenticated roles |
| `GET` | `/api/protected/manager-orders` | Bearer JWT | `orders:write` | Protected queue endpoint (`manager`, `admin`) |
| `POST` | `/api/protected/manager-orders` | Bearer JWT | `orders:write` | Validated protected mutation (`manager`, `admin`) |
| `GET` | `/api/protected/admin-config` | Bearer JWT | `config:write` | Security policy and migration ledger (`admin` only) |

### Standardized Error Envelope

All error responses return structured JSON:

```json
{
  "error": {
    "code": "FORBIDDEN",
    "message": "Role 'viewer' lacks required permission 'orders:write'.",
    "requiredPermission": "orders:write",
    "currentRole": "viewer"
  }
}
```

---

## Local Setup & Commands

### Prerequisites

- **Node.js 22+** (uses built-in `node:sqlite` and native TypeScript type-stripping)

### 1. Install Dependencies

```bash
npm install
```

### 2. Configure Environment (Optional)

No external API keys or tokens are required. Copy `.env.example` to `.env` only if you want to customize runtime settings:

```bash
cp .env.example .env
```

If `JWT_SECRET` is not set in the runtime environment, the server automatically generates a cryptographically random 256-bit key in memory on startup.

### 3. Start Development Server

```bash
npm run dev
```

Open `http://localhost:3000`. On first launch, use the **Initial Admin** tab to claim your administrator account, then test registration, RBAC enforcement, token rotation, replay detection, and audit logging.

### 4. Run Automated Integration Tests

```bash
npm test
```

### 5. Production Build & Run

```bash
npm run build
npm start
```

### 6. Docker Deployment

```bash
docker build -t authcore-jwt-microservice .
docker run -p 3000:3000 -e JWT_SECRET="replace-with-32-plus-char-random-secret" authcore-jwt-microservice
```

---

## Project Structure

```text
├── server.ts                        # Full-stack Express + Vite/static entry point
├── server/
│   ├── app.ts                       # Express app factory, headers, error handling
│   ├── config.ts                    # Environment & ephemeral CSPRNG JWT key config
│   ├── types.ts                     # Domain types (users, roles, claims, audit)
│   ├── db/
│   │   ├── index.ts                 # SQLite connection (WAL + foreign keys)
│   │   └── migrations.ts            # Versioned SQL migrations & RBAC seed matrix
│   ├── middleware/
│   │   ├── authMiddleware.ts        # Bearer JWT verification & RBAC guards
│   │   └── rateLimit.ts             # Sliding-window auth route rate limiter
│   ├── routes/
│   │   ├── authRoutes.ts            # Bootstrap, register, login, refresh, logout
│   │   └── adminRoutes.ts           # Governance, sessions, audit, protected endpoints
│   ├── security/
│   │   ├── crypto.ts                # scrypt password hashing & SHA-256 token digests
│   │   └── jwt.ts                   # HS256 JWT issuance and strict verification
│   └── services/
│       ├── auditService.ts          # Immutable audit persistence & filtering
│       └── rbacService.ts           # Role-permission lookup & safety checks
├── src/
│   ├── App.tsx                      # Workspace shell & in-memory token state
│   ├── api/client.ts                # Fetch wrapper with Bearer header & timing
│   ├── types/auth.ts                # Frontend API contract interfaces
│   └── components/
│       ├── AuthGate.tsx             # Admin bootstrap, login, and registration UI
│       ├── TokenInspectorView.tsx   # Live JWT claims, TTL, rotation & replay test
│       ├── RbacSimulatorView.tsx    # Interactive protected endpoint tester
│       ├── UsersGovernanceView.tsx  # User provisioning, roles & suspension controls
│       ├── SessionsView.tsx         # Refresh family monitor & revocation UI
│       ├── AuditLedgerView.tsx      # Searchable/filterable security audit viewer
│       └── ApiDocsView.tsx          # In-app endpoint & security reference
├── tests/auth.test.ts               # End-to-end integration test suite
├── Dockerfile                       # Multi-stage production container
└── .env.example                     # Non-secret environment template
```

---

## Known Limitations & Future Improvements

- **Ephemeral Fallback Secret**: Without `JWT_SECRET` set in production, restarting the server generates a new in-memory signing key and invalidates prior access tokens. Always set `JWT_SECRET` in production deployments.
- **Single-Node SQLite**: Uses `node:sqlite` in WAL mode for zero-setup portability; multi-instance horizontal scaling would swap the DB adapter to PostgreSQL.
- **In-Memory Client Tokens**: Access and refresh tokens remain strictly in JavaScript memory to eliminate `localStorage` XSS exposure; refreshing the browser tab requires signing in again unless an `HttpOnly` refresh cookie transport is enabled.
