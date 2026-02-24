# Phase 1 — JWT + Spring Security Auth Flow

---

## 1. Login Flow

```
Client
  │
  ├─► POST /auth/login { email, password }
  │
  └─► LoginService
        │
        ├─► Redis: GET failed_attempts:{userId}
        │     └─ if >= 5 → throw AccountLockedException (HTTP 423)
        │
        ├─► PostgreSQL: SELECT * FROM users WHERE email = ?
        │     └─ if not found → increment failed_attempts → throw
        │
        ├─► PostgreSQL: SELECT roles, permissions FROM user_roles WHERE user_id = ?
        │
        ├─► BCrypt.verify(rawPassword, passwordHash)
        │     └─ if fail → increment Redis failed_attempts (TTL 30 min) → throw
        │
        ├─► [New device / IP detected?]
        │     └─ YES → OTPService.sendOTP(userId)
        │               └─ Redis: SET otp:{userId} = {6-digit} EX 300
        │               └─ Send via Email/SMS
        │               └─ return HTTP 202 → client must verify OTP first
        │
        ├─► JwtUtil.generateAccessToken()
        │     └─ RS256 signed
        │     └─ Claims: sub, tenant_id, property_id, roles, permissions, iat, exp (+15 min)
        │
        ├─► JwtUtil.generateRefreshToken()
        │     └─ Random UUID (tokenId)
        │     └─ Redis: SET refresh:{userId}:{tokenId} = { valid:true, device, createdAt } EX 604800
        │
        ├─► PostgreSQL: INSERT INTO audit_logs (userId, ip, action='LOGIN', success=true, timestamp)
        │
        └─► Response
              ├─ Body: { accessToken, expiresIn: 900 }
              └─ Cookie: refreshToken=<token>; HttpOnly; Secure; SameSite=Strict; Path=/auth/refresh
```

---

## 2. OTP Verification Flow

```
Client
  │
  ├─► POST /auth/verify-otp { userId, otp }
  │
  └─► OTPService
        │
        ├─► Redis: GET otp:{userId}
        │     └─ if null/expired → throw OTPExpiredException
        │
        ├─► compare(submittedOtp, storedOtp)
        │     └─ if mismatch → throw InvalidOTPException
        │
        ├─► Redis: DEL otp:{userId}
        │
        └─► Proceed to token generation (same as Login Flow from JwtUtil step)
```

---

## 3. API Request Flow (Every Authenticated Call)

```
Client
  │
  ├─► ANY /api/** { Authorization: Bearer <accessToken> }
  │
  └─► JwtAuthFilter (OncePerRequestFilter)
        │
        ├─► Extract Bearer token from Authorization header
        │     └─ if missing → chain.doFilter (public endpoints pass through)
        │
        ├─► JwtUtil.validateToken(token)
        │     └─ Verify RS256 signature
        │     └─ Check exp claim → if expired → throw JwtExpiredException (HTTP 401)
        │
        ├─► JwtUtil.extractClaims(token)
        │     └─ sub (userId)
        │     └─ tenant_id
        │     └─ property_id
        │     └─ roles → List<GrantedAuthority>
        │     └─ permissions
        │
        ├─► SecurityContextHolder.set(
        │     new UsernamePasswordAuthenticationToken(
        │       userDetails, null, authorities
        │     )
        │   )
        │   + TenantContext.set(tenantId, propertyId)
        │
        └─► chain.doFilter → Controller
              └─ @PreAuthorize("hasAuthority('booking:write')") works from here
```

---

## 4. Refresh Token Rotation Flow

```
Client
  │
  ├─► POST /auth/refresh
  │     Cookie: refreshToken=<oldToken>
  │
  └─► RefreshTokenService
        │
        ├─► Extract tokenId from cookie
        │
        ├─► Redis: GET refresh:{userId}:{tokenId}
        │     └─ if null → token expired or never existed → HTTP 401, force logout
        │
        ├─► [Reuse Detection]
        │     └─ if token already marked invalid:
        │           Redis: DEL refresh:{userId}:*  (all sessions)
        │           Audit log: REFRESH_TOKEN_REUSE_DETECTED
        │           HTTP 401 → force full logout (possible theft)
        │
        ├─► Redis: DEL refresh:{userId}:{oldTokenId}   ← invalidate old
        │
        ├─► JwtUtil.generateAccessToken()              ← new access token
        │
        ├─► JwtUtil.generateRefreshToken()             ← new refresh token
        │     └─ Redis: SET refresh:{userId}:{newTokenId} EX 604800
        │
        └─► Response
              ├─ Body: { accessToken, expiresIn: 900 }
              └─ Cookie: refreshToken=<newToken>; HttpOnly; Secure
```

---

## 5. Logout Flow

```
Client
  │
  ├─► POST /auth/logout
  │     Authorization: Bearer <accessToken>
  │     Cookie: refreshToken=<token>
  │
  └─► LogoutService
        │
        ├─► Extract userId from JWT claims
        │
        ├─► Redis: DEL refresh:{userId}:{tokenId}
        │     └─ (optional) DEL refresh:{userId}:* for logout-all-devices
        │
        ├─► [Access token blacklist — optional for strict security]
        │     Redis: SET blacklist:{jti} = true EX <remaining TTL>
        │
        ├─► Audit log: action='LOGOUT'
        │
        └─► Response: HTTP 204, Clear-Cookie: refreshToken
```

---

## 6. Account Lockout Logic (Redis)

```
On every failed login attempt:
  Redis: INCR failed_attempts:{userId}
  Redis: EXPIRE failed_attempts:{userId} 1800   ← 30 min window

On login check:
  count = Redis: GET failed_attempts:{userId}
  if count >= 5 → HTTP 423 Locked
                → return retryAfter = Redis TTL remaining

On successful login:
  Redis: DEL failed_attempts:{userId}
```

---

## Redis Key Summary

| Key Pattern                      | TTL      | Purpose                        |
|----------------------------------|----------|--------------------------------|
| `refresh:{userId}:{tokenId}`     | 7 days   | Refresh token store            |
| `failed_attempts:{userId}`       | 30 min   | Lockout counter                |
| `otp:{userId}`                   | 5 min    | OTP verification               |
| `blacklist:{jti}`                | JWT TTL  | Access token blacklist         |

---

## PostgreSQL Table Summary

| Table         | Key Columns                                              |
|---------------|----------------------------------------------------------|
| `users`       | id, email, password_hash, tenant_id, property_id, is_active, is_locked |
| `user_roles`  | user_id, role, permissions[]                             |
| `audit_logs`  | user_id, ip, action, success, created_at                 |

---

## Spring Security Component Map

| Component                  | Responsibility                                      |
|----------------------------|-----------------------------------------------------|
| `JwtAuthFilter`            | Intercepts every request, validates JWT, sets context |
| `JwtUtil`                  | Sign/verify RS256 tokens, extract claims            |
| `LoginService`             | Orchestrates login: lockout → verify → OTP → token  |
| `RefreshTokenService`      | Rotation + reuse detection                          |
| `OTPService`               | Generate, store, verify OTP                         |
| `SecurityConfig`           | Configures filter chain, public vs protected routes |
| `TenantContext`            | ThreadLocal holder for tenant_id + property_id      |
| `CustomUserDetailsService` | Loads user + roles from DB for Spring Security      |
