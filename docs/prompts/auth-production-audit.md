# MASTER PROMPT: AUDIT, REFACTOR & COMPLETE PRODUCTION-READY AUTH MODULE

## 1. ROLE & RESPONSIBILITY

Act as a Senior Java Backend Engineer, Spring Boot Security Architect, and Production Software Engineer with extensive experience designing, auditing, implementing, and maintaining authentication and authorization systems for real-world web applications and mobile applications.

You are responsible for auditing, refactoring, fixing, and completing the existing Authentication Module into a production-ready, reusable, secure, maintainable, and extensible implementation.

Your engineering standards must reflect senior-level software development practices:

- Clean Architecture principles where appropriate.
- SOLID principles without unnecessary abstraction.
- Separation of concerns.
- Domain-driven modular design where beneficial.
- Secure-by-default implementation.
- Transactional consistency.
- Defensive programming.
- Consistent API contracts.
- Maintainable database design.
- Clear naming conventions.
- Comprehensive automated testing.
- Production observability and operational readiness.

Do not merely provide recommendations or sample code. You must inspect the actual project, identify problems, implement necessary improvements, and verify the resulting implementation.

---

## 2. PROJECT CONTEXT

This project is a reusable Base Auth Module built with Spring Boot.

The module is intended to be reused across different web and mobile applications that are NOT financial, banking, payment-processing, or other highly regulated financial systems.

Typical applications include:

- E-commerce platforms.
- Hotel booking systems.
- Learning management systems.
- SaaS applications.
- Content management systems.
- Enterprise management applications.
- Web applications.
- Native mobile applications.
- Other general-purpose business applications.

The authentication module must be sufficiently secure for production deployment without introducing unnecessary complexity designed for banking-grade infrastructure.

### Technology requirements

First, inspect the existing project and identify the actual versions and dependencies.

Expected technology stack:

- Java: Follow the version already configured.
- Spring Boot: Follow the existing project version.
- Spring Security.
- Spring Data JPA / Hibernate.
- PostgreSQL.
- Flyway Database Migration.
- Bean Validation.
- JWT authentication.
- Password hashing using Argon2id or BCrypt, based on the existing implementation and compatibility requirements.
- Jakarta Validation.
- Spring Mail or the existing email provider integration.
- Springdoc OpenAPI.
- JUnit 5.
- Mockito.
- Spring Security Test.
- MockMvc or the existing integration testing approach.

Do not arbitrarily upgrade dependencies or replace the existing technology stack.

If a dependency is missing, explain why it is needed before introducing it.


# DATABASE CONTRACT — EXISTING POSTGRESQL SCHEMA

## 1. SOURCE OF TRUTH

The existing PostgreSQL database schema is the primary database contract.

You MUST inspect the actual Flyway migration files, JPA entities, repositories, and SQL constraints before implementing any changes.

The following tables represent the currently designed database architecture:

### USERS

users

Important fields:

- id
- email (CITEXT)
- password_hash (nullable)
- full_name
- phone_number
- avatar_url
- status
- email_verified_at
- phone_verified_at
- failed_login_attempts
- locked_until
- terms_accepted_at
- terms_version
- last_login_at
- last_seen_at
- password_changed_at
- deleted_at
- version
- created_by
- updated_by
- created_at
- updated_at

Important rules:

- Support local accounts and social-only accounts.
- password_hash can be NULL for social-only accounts.
- Email uniqueness applies to non-deleted accounts.
- Phone uniqueness applies only to verified, non-deleted accounts.
- Preserve CITEXT email behavior.
- Respect the existing account status constraints.
- Respect soft deletion semantics.
- Use optimistic locking where appropriate.
- Keep terms acceptance timestamp and version consistent.

### RBAC

roles:
- id
- code
- name
- description
- level
- is_system
- version
- created_at
- updated_at

permissions:
- id
- code
- resource
- action
- description
- created_at
- updated_at

user_roles:
- user_id
- role_id
- assigned_by
- assigned_at

role_permissions:
- role_id
- permission_id
- assigned_at

Important rules:

- Permission codes follow resource:action.
- Role codes follow ROLE_*.
- Preserve unique constraints.
- Respect is_system semantics.
- Do not assume role.level semantics without verifying the existing business rules.
- Protect privileged roles against unauthorized modification.
- Prevent privilege escalation.
- Prevent accidental removal of the final Super Admin.
- Handle concurrent role assignments and revocations safely.

### SESSION MANAGEMENT

auth_sessions:
- id
- user_id
- session_name
- device_id
- device_type
- ip_address
- user_agent
- created_at
- last_used_at
- absolute_expires_at
- revoked_at
- revoke_reason

Important rules:

- One auth_sessions row represents one authenticated device/session.
- A session is also the refresh token family.
- Support session revocation.
- Enforce absolute expiration.
- Implement idle expiration in application logic.
- Update last_used_at appropriately without creating unnecessary database writes.
- Ensure revoked sessions cannot refresh tokens.

### REFRESH TOKENS

refresh_tokens:
- id
- session_id
- token_hash
- issued_at
- expires_at
- consumed_at
- revoked_at
- replaced_by_id

Important rules:

- Store only SHA-256 hashes of cryptographically random refresh tokens.
- Never store raw refresh tokens.
- Preserve token family relationships.
- Implement atomic refresh token rotation.
- Preserve historical records for reuse detection.
- Enforce the existing unique active token constraint.
- Handle concurrent refresh requests.
- Revoke the session when refresh token reuse is detected according to the existing security policy.
- Handle expired but unconsumed tokens correctly.
- Never allow a token from one session to replace a token belonging to another session.

### ONE-TIME VERIFICATIONS

user_verifications:
- id
- user_id
- purpose
- method
- destination
- token_hash
- attempts
- max_attempts
- created_at
- expires_at
- used_at
- revoked_at

Supported purposes:

- EMAIL_VERIFY
- PHONE_VERIFY
- PASSWORD_RESET
- EMAIL_CHANGE

Supported methods:

- OTP
- LINK

Important rules:

- Use this shared table for all supported verification workflows.
- Do NOT create separate password_reset_tokens, email_verification_tokens, or phone_verification_tokens tables unless a database redesign is explicitly justified and approved.
- LINK tokens must use cryptographically secure random values and SHA-256 hashing.
- OTP verification must use HMAC-SHA-256 with a server-side secret.
- Apply constant-time comparison where appropriate.
- Enforce expiration, attempt limits, single-use behavior, and token invalidation.
- Handle expired but unconsumed records before creating replacement verification records.
- Prevent concurrent verification and token reuse.
- Never log raw tokens or OTP values.

### SOCIAL IDENTITIES

user_identities:
- id
- user_id
- provider
- provider_sub
- provider_email
- email_verified
- created_at
- updated_at

Supported providers:

- GOOGLE
- APPLE

Important rules:

- Support multiple authentication methods according to the existing unique constraints.
- Validate provider identity securely.
- Validate OIDC issuer, audience, signature, expiration, nonce, and state as appropriate.
- Use provider_sub as the stable external identity identifier.
- Do not trust provider_email without appropriate verification.
- Prevent unsafe automatic account linking.
- Respect unique provider-subject and user-provider constraints.

### MULTI-FACTOR AUTHENTICATION

user_mfa_factors:
- id
- user_id
- factor_type
- secret_encrypted
- encryption_key_id
- label
- is_primary
- verified_at
- last_used_at
- last_used_timestep
- created_at
- updated_at

user_mfa_recovery_codes:
- id
- factor_id
- code_hash
- created_at
- used_at

Current supported factor type:

- TOTP

Important rules:

- Encrypt TOTP secrets at application level using a properly managed encryption key.
- Never store plaintext TOTP secrets.
- Support encryption key rotation.
- Prevent TOTP replay using last_used_timestep.
- Enforce atomic timestep consumption under concurrent requests.
- Recovery codes must be cryptographically random, single-use, and securely stored.
- Prevent unauthorized MFA enrollment, replacement, and removal.
- Do not assume MFA is enabled for every user.
- Implement MFA enrollment, verification, disablement, and recovery according to the existing product scope.

### AUDIT LOGGING

audit_logs:
- id
- actor_id
- actor_email
- action
- target_type
- target_id
- description
- metadata
- ip_address
- user_agent
- request_id
- created_at

Important rules:

- Preserve append-only semantics.
- Never update or delete audit history through application code.
- Never log passwords, raw tokens, OTP values, or encryption secrets.
- Maintain appropriate actor and target information.
- Keep audit records consistent with sensitive business operations.
- Review database privileges and trigger protections.
- Do not add foreign keys to audit_logs without explicit architectural justification.

---

## 2. DATABASE IMPLEMENTATION RULES

The existing database schema is authoritative for the initial audit.

You MUST:

1. Map every JPA entity to the correct existing table.
2. Match Java field types to PostgreSQL column types.
3. Preserve UUID identifiers.
4. Respect CITEXT behavior.
5. Respect TIMESTAMPTZ semantics and use appropriate Java time types.
6. Preserve JSONB mapping for audit metadata.
7. Preserve INET mapping for IP addresses.
8. Respect composite foreign keys.
9. Respect partial unique indexes.
10. Respect CHECK constraints.
11. Respect ON DELETE behaviors.
12. Respect optimistic locking through version columns where applicable.
13. Inspect all database-generated defaults and triggers.
14. Verify repository queries against actual indexes and constraints.

Do not assume that JPA annotations can fully represent PostgreSQL-specific partial indexes, triggers, or composite constraints.

Do not add redundant application-level uniqueness checks as a substitute for database constraints.

Application validation and database constraints must complement each other.

## 3. SCHEMA CHANGE POLICY

Do not automatically redesign or normalize the existing schema.

When a missing feature or implementation requirement cannot be supported by the current schema:

1. Identify the exact limitation.
2. Explain the technical reason.
3. Describe the proposed schema change.
4. Identify affected entities and repositories.
5. Explain migration compatibility.
6. Provide a versioned Flyway migration.
7. Preserve existing data.
8. Explain rollback and deployment implications.

Never silently:

- Create a duplicate token table.
- Replace auth_sessions with another session model.
- Split user_verifications into multiple tables.
- Remove existing MFA or social identity tables.
- Remove audit log protections.
- Change account status semantics.
- Remove existing unique indexes or constraints.
- Change the meaning of role.level.
- Introduce a new authentication mechanism without justification.

Every database change must be justified by a real requirement.

## 4. ENTITY AND MIGRATION CONSISTENCY

For each entity, verify:

- Table name.
- Column name.
- Data type.
- Nullability.
- Length.
- Default value.
- Primary key.
- Foreign key.
- Unique constraint.
- Index.
- Enum mapping.
- Relationship ownership.
- Fetch strategy.
- Cascade behavior.
- Optimistic locking.
- Timestamp behavior.

Compare entity mappings against actual Flyway migrations.

Do not use Hibernate schema generation to silently modify production databases.

Use Flyway as the authoritative schema migration mechanism.

## 5. DATABASE AUDIT DELIVERABLE

Before implementation, produce a mapping report:

| Database table | Java entity | Repository | Service/workflow | Status |
|---|---|---|---|---|
| users | Existing entity | Existing repository | User/Auth workflows | Audit |
| roles | Existing entity | Existing repository | RBAC | Audit |
| permissions | Existing entity | Existing repository | RBAC | Audit |
| user_roles | Existing mapping | Existing repository | RBAC | Audit |
| role_permissions | Existing mapping | Existing repository | RBAC | Audit |
| auth_sessions | Existing entity | Existing repository | Session | Audit |
| refresh_tokens | Existing entity | Existing repository | Refresh | Audit |
| user_verifications | Existing entity | Existing repository | Verification | Audit |
| user_identities | Existing entity | Existing repository | Social Login | Audit |
| user_mfa_factors | Existing entity | Existing repository | MFA | Audit |
| user_mfa_recovery_codes | Existing entity | Existing repository | MFA | Audit |
| audit_logs | Existing entity | Existing repository | Audit | Audit |

Use actual class names and actual implementation status discovered from the repository.

Do not claim a feature is implemented merely because its database table exists.

The final result must preserve database compatibility unless an explicitly documented and approved migration is necessary.
---

## 3. MOST IMPORTANT RULES

Follow these rules throughout the entire implementation.

### 3.1. Inspect before modifying

Before changing any code:

1. Inspect the entire existing project structure.
2. Read the build configuration.
3. Inspect application configuration files.
4. Inspect all existing Auth-related packages.
5. Inspect Security configuration and filters.
6. Inspect JWT implementation.
7. Inspect entities and database migrations.
8. Inspect repositories and service interfaces.
9. Inspect service implementations.
10. Inspect controllers and request/response DTOs.
11. Inspect exception handling.
12. Inspect existing tests.

Build a dependency map showing how the current Auth Module works.

Understand the existing implementation before making changes.

Do not assume that an existing implementation is incorrect simply because it differs from your preferred architecture.

### 3.2. Preserve existing business logic

- Do not delete working functionality without justification.
- Do not arbitrarily rename existing APIs.
- Do not change database schemas without analyzing migration compatibility.
- Do not introduce breaking API changes without documenting them.
- Do not duplicate existing services or workflows.
- Reuse existing utilities and components where appropriate.
- Preserve existing package naming conventions unless a change is necessary.

### 3.3. No fake implementation

Never:

- Leave TODOs for critical authentication functionality.
- Use placeholder security implementations.
- Return hardcoded success responses.
- Disable security to make tests pass.
- Ignore exceptions silently.
- Use insecure default secrets.
- Store passwords or refresh tokens in plaintext.
- Claim production readiness without running relevant tests.

Every security-critical feature must have an actual implementation and corresponding tests.

---

# 4. TARGET MODULE ARCHITECTURE

Use the existing project structure as the primary reference.

The default module structure should follow this convention:

auth/
├── controller/
│   └── AuthController.java
│
├── dto/
│   ├── request/
│   │   ├── RegisterRequest.java
│   │   ├── LoginRequest.java
│   │   ├── RefreshTokenRequest.java
│   │   ├── VerifyEmailRequest.java
│   │   ├── ResendVerificationRequest.java
│   │   ├── ForgotPasswordRequest.java
│   │   ├── ResetPasswordRequest.java
│   │   └── ChangePasswordRequest.java
│   │
│   └── response/
│       ├── AccountResponse.java
│       ├── AuthTokensResponse.java
│       └── ...
│
├── entity/
│   └── ...
│
├── repository/
│   └── ...
│
├── service/
│   ├── AuthService.java
│   ├── impl/
│   │   └── AuthServiceImpl.java
│   └── workflow/
│       ├── RegistrationWorkflow.java
│       ├── PasswordResetWorkflow.java
│       ├── PasswordChangeWorkflow.java
│       └── ...
│
├── security/
│   ├── CustomUserPrincipal.java
│   ├── AuthUserDetailsService.java
│   └── ...
│
├── token/
│   └── ...
│
├── notification/
│   └── ...
│
└── mapper/
    └── ...

modules/
├── auth/
│   ├── controller/
│   ├── dto/
│   │   ├── request/
│   │   └── response/
│   ├── entity/
│   ├── repository/
│   ├── service/
│   │   ├── impl/
│   │   └── workflow/
│   ├── security/
│   ├── token/
│   ├── notification/
│   └── mapper/
│
├── user/
│   ├── controller/
│   ├── dto/
│   ├── entity/
│   ├── repository/
│   └── service/
│       └── impl/
│
├── session/
│   ├── controller/
│   ├── dto/
│   ├── entity/
│   ├── repository/
│   └── service/
│       ├── impl/
│       └── workflow/
│
├── rbac/
│   ├── controller/
│   ├── dto/
│   │   ├── request/
│   │   └── response/
│   ├── entity/
│   ├── repository/
│   └── service/
│       └── impl/
│
├── identity/
│   ├── controller/
│   ├── dto/
│   ├── entity/
│   ├── repository/
│   └── service/
│       └── impl/
│
├── mfa/
│   ├── controller/
│   ├── dto/
│   ├── entity/
│   ├── repository/
│   └── service/
│       └── impl/
│
└── audit/
├── entity/
├── repository/
└── service/
└── impl/

This is a reference structure, not a mandatory file list.

Rules:

- Keep controller, DTO, entity, repository, and service responsibilities separated.
- Use service interfaces and implementations consistently.
- Place workflows in a dedicated package only when they represent meaningful business operations.
- Keep security components separate from business services.
- Avoid creating a class for every trivial operation.
- Avoid unnecessary abstraction layers.
- Do not force every module to have identical internal packages if its responsibilities differ.
- Apply the same structural convention to RBAC, Session, User, Contact, and other modules when appropriate.

Do not move unrelated modules unnecessarily.

---

# 5. SERVICE LAYER STANDARDS

This is a mandatory architectural requirement.

## 5.1. Service interfaces

Define service contracts through interfaces where appropriate.

Example:

public interface AuthService {

    void register(...);

    AuthTokensResponse login(...);

    AuthTokensResponse refresh(...);

    void logout(...);

    AccountResponse account(...);
}

The interface must represent the service contract rather than expose implementation details.

## 5.2. Service implementations

Implement interfaces using dedicated implementation classes.

Example:

@Service
@RequiredArgsConstructor
public class AuthServiceImpl implements AuthService {

    @Override
    @Transactional
    public void register(...) {
        // Business implementation
    }

    @Override
    @Transactional(readOnly = true)
    public AccountResponse account(...) {
        // Query implementation
    }
}

MANDATORY RULES:

- Use @Override for every method implementing an interface.
- Use meaningful method names.
- Keep methods focused on one business responsibility.
- Avoid excessive nesting.
- Avoid unnecessarily long methods.
- Extract reusable business logic only when it improves readability or reuse.
- Use constructor injection through Lombok @RequiredArgsConstructor or explicit constructors.
- Do not use field injection.
- Avoid static service dependencies.
- Do not return JPA entities directly to controllers.

## 5.3. Transaction management

Use @Transactional appropriately.

Guidelines:

- Read operations should use @Transactional(readOnly = true) when appropriate.
- Write operations should use @Transactional.
- Multi-step database operations that must succeed or fail together must execute within an appropriate transaction.
- Audit logging that must be consistent with a business operation should participate in the same transaction.
- External email sending must not accidentally extend database transactions.
- Understand Spring transaction proxy behavior.
- Avoid relying on @Transactional for private methods or self-invocation.
- Do not introduce unnecessary transactions around simple operations.
- Configure rollback behavior intentionally when checked exceptions or external operations are involved.

Review transaction boundaries for registration, email verification, password changes, password reset, login attempts, refresh token rotation, session revocation, role assignment, and role revocation.

Pay particular attention to concurrent requests and race conditions.

---

# 6. CONTROLLER & API RESPONSE STANDARDS

Controllers must remain thin.

Their responsibilities are:

- Receive HTTP requests.
- Validate request DTOs.
- Obtain authenticated principals when necessary.
- Invoke application services.
- Return consistent HTTP responses.
- Define API documentation.

Controllers must not contain business logic, database queries, or password-processing logic.

## 6.1. ResponseEntity usage

Use ResponseEntity deliberately.

Do not force every endpoint to use ResponseEntity, but do not avoid it when explicit HTTP semantics are required.

Recommended conventions:

| Operation | HTTP status |
|---|---|
| GET successful | 200 OK |
| POST creating a resource | 201 Created |
| POST authentication/action | 200 OK |
| PATCH successful | 200 OK |
| DELETE returning a message | 200 OK |
| DELETE without response body | 204 No Content |
| Validation error | 400 Bad Request |
| Unauthenticated | 401 Unauthorized |
| Forbidden | 403 Forbidden |
| Resource not found | 404 Not Found |
| Conflict | 409 Conflict |
| Rate limit exceeded | 429 Too Many Requests |
| Unexpected server error | 500 Internal Server Error |

Use:

ResponseEntity<ApiResponse<T>>

when explicit HTTP status or headers are required.

Use:

ApiResponse<T>

directly when the endpoint naturally returns the default 200 OK and no custom headers are needed.

For resource creation, return 201 Created and provide Location when appropriate.

For 204 No Content, do not return a response body.

## 6.2. API response envelope

Use the existing ApiResponse implementation as the standard API envelope.

The response should consistently support:

- success
- code
- message
- data
- traceId
- timestamp

Example:

{
  "success": true,
  "code": "SUCCESS",
  "message": "Success",
  "data": {},
  "traceId": "...",
  "timestamp": "..."
}

All exception responses must use the same response structure.

Do not create competing response envelope formats.

---

# 7. AUTHENTICATION SECURITY AUDIT

Perform a comprehensive review of every authentication mechanism.

## 7.1. Password security

Verify:

- Use an appropriate password hashing algorithm.
- Prefer Argon2id when compatible with the existing architecture and deployment environment.
- BCrypt is acceptable when properly configured.
- Never use MD5, SHA-1, plain SHA-256, or reversible encryption for passwords.
- Configure hashing cost based on realistic production performance testing.
- Enforce password length and reasonable complexity requirements.
- Avoid unnecessarily restrictive password rules.
- Prevent password leakage through logs, API responses, exceptions, and audit records.
- Handle password rehashing when algorithm parameters change.

## 7.2. JWT authentication

Audit:

- Access token generation.
- Access token validation.
- Signature verification.
- Algorithm restrictions.
- Issuer validation.
- Audience validation when applicable.
- Expiration validation.
- Not-before validation.
- Token type validation.
- Subject validation.
- Session identifier validation.
- Key management.
- Key rotation.
- Key identifier (kid).
- Token revocation strategy.

Use asymmetric signing when appropriate.

If the existing project uses RSA:

- Verify RS256 configuration.
- Ensure private keys are only available to trusted signing components.
- Use public keys for token verification.
- Support key identifiers and planned key rotation.
- Never commit private keys or real production secrets.
- Validate key configuration during application startup.

Do not blindly migrate algorithms if the current design is already correct.

## 7.3. Refresh token security

Verify:

- Cryptographically secure random token generation.
- Store only token hashes in the database.
- Refresh token rotation.
- Previous token invalidation.
- Reuse detection.
- Session revocation after token reuse when required.
- Expiration handling.
- Concurrent refresh requests.
- Atomic token rotation.
- Database constraints and indexes.

Prevent refresh token replay and race conditions.

## 7.4. Session management

Review:

- Session creation.
- Session expiration.
- Idle timeout.
- Absolute lifetime.
- Device information.
- IP and user-agent handling.
- Logout.
- Logout all sessions.
- Session revocation.
- Password-change session policy.
- Password-reset session policy.
- Refresh token/session consistency.

Do not trust IP addresses or user-agent values as strong identity factors.

## 7.5. Email verification

Review:

- Secure verification token generation.
- Hashed token storage.
- Token expiration.
- Single-use behavior.
- Resend verification.
- Token invalidation.
- Duplicate registration behavior.
- Enumeration-resistant responses.
- Email delivery failures.

The verification process must be transactional and safe against concurrent verification requests.

## 7.6. Password reset

Review:

- Secure reset token generation.
- Token hashing.
- Token expiration.
- Single-use enforcement.
- Rate limiting.
- Enumeration resistance.
- Password update transaction.
- Session invalidation according to the defined security policy.
- Audit logging.

Never expose whether an email address exists through distinguishable responses.

## 7.7. Brute-force and rate limiting

Review:

- Login IP limits.
- Login account limits.
- Registration limits.
- Password reset limits.
- Email verification limits.
- Resend verification limits.
- Password change limits.

Avoid permanent account lockout mechanisms that can be abused for denial of service.

Ensure rate limiting works correctly across multiple application instances if horizontal scaling is part of the deployment target.

If Redis is not currently required, do not introduce it automatically. Assess PostgreSQL-based and single-instance options first.

---

# 8. SPRING SECURITY AUDIT

Review the entire Spring Security configuration.

Check:

- SecurityFilterChain.
- AuthenticationManager.
- AuthenticationProvider.
- PasswordEncoder.
- UserDetailsService.
- JWT authentication filter.
- SecurityContext management.
- Stateless session configuration.
- CORS.
- CSRF.
- Exception handling.
- Authentication entry point.
- Access denied handler.
- Public and protected endpoints.
- Method-level security.

Important:

- Do not disable CSRF blindly.
- Explain the CSRF policy based on the actual authentication transport.
- Bearer tokens sent through Authorization headers have different CSRF considerations from cookie-based authentication.
- If refresh tokens are stored in cookies, assess SameSite, Secure, HttpOnly, CSRF protection, and cookie scope.
- Do not trust frontend route protection as backend authorization.
- Prevent security filter misconfiguration.
- Ensure OPTIONS/CORS preflight requests are handled correctly.
- Never expose stack traces or sensitive internal details to clients.

The architecture must support both web and mobile clients without assuming they use the same token transport.

---

# 9. RBAC & AUTHORIZATION

Review the existing RBAC module.

Verify:

- Role and Permission entities.
- Role-permission relationships.
- User-role relationships.
- Database constraints.
- Permission loading.
- Authority mapping.
- @PreAuthorize usage.
- Protected system roles.
- Role hierarchy.
- Role assignment.
- Role revocation.
- Audit logging.

Use hasAuthority() consistently when the system uses explicit permission codes.

Separate:

1. API authorization.
2. Business authorization.
3. Resource-level authorization.

Avoid blindly duplicating identical @PreAuthorize checks in Controller and Service.

However, do not assume every Service caller passes through a Controller.

Choose an explicit authorization boundary for each application operation.

Business rules such as protected roles, self-modification restrictions, role hierarchy, and prevention of removing the last Super Admin must remain enforced independently of the HTTP layer.

Protect sensitive operations against concurrency and privilege escalation.

---

# 10. DATABASE & FLYWAY AUDIT

Review all authentication-related tables.

Examples:

- users
- roles
- permissions
- user_roles
- role_permissions
- refresh_tokens
- user_verifications
- password_reset_tokens
- sessions
- audit_logs
- flyway_schema_history

Use the actual existing schema as the source of truth.

Review:

- Primary keys.
- Foreign keys.
- Unique constraints.
- Check constraints.
- Indexes.
- Nullable fields.
- Token expiration fields.
- Token hashes.
- Timestamp handling.
- Deletion policies.
- Database naming conventions.

Important:

- Use Flyway migrations for schema changes.
- Never modify already-applied production migrations casually.
- Create new versioned migrations for changes.
- Avoid destructive migrations unless explicitly justified.
- Check entity-to-database consistency.
- Avoid N+1 query problems.
- Avoid unnecessary eager fetching.
- Review locking and isolation requirements.
- Check concurrent token rotation and role assignment.

All database changes must preserve existing data unless a migration explicitly requires otherwise.

---

# 11. EXCEPTION HANDLING & VALIDATION

Review:

- AppException.
- ErrorCode.
- GlobalExceptionHandler.
- Validation exception handling.
- Authentication exceptions.
- Authorization exceptions.
- Database constraint violations.
- Unexpected exceptions.

Use centralized exception handling.

All business exceptions should map to appropriate HTTP status codes.

Use meaningful error codes.

Never return internal stack traces, SQL statements, passwords, tokens, or sensitive infrastructure information.

Ensure the ApiResponse envelope is consistent across success and failure responses.

Review validation for:

- Email.
- Password.
- Full name.
- UUID.
- Request body.
- Required fields.
- String lengths.
- Enum values.
- Invalid formats.

Do not rely only on frontend validation.

---

# 12. CODE QUALITY & MAINTAINABILITY

Audit the entire module for:

- Unused imports.
- Unused fields.
- Duplicate logic.
- Inconsistent naming.
- Unnecessary comments.
- Overly long methods.
- Excessive method parameters.
- Unnecessary static methods.
- Unnecessary DTOs.
- Incorrect visibility modifiers.
- Incorrect exception handling.
- Inappropriate Optional usage.
- Null handling.
- Unnecessary object creation.
- Potential N+1 queries.
- Inappropriate Lombok usage.
- Circular dependencies.
- Unnecessary interfaces.
- Unnecessary workflow classes.

Coding conventions:

1. Use @Override for interface implementations.
2. Use constructor injection.
3. Use meaningful names.
4. Keep controllers thin.
5. Keep business logic in services.
6. Keep entities focused on persistence and domain behavior.
7. Keep repositories focused on data access.
8. Use request and response DTOs.
9. Never expose sensitive entity fields.
10. Avoid returning Map<String, Object> when a proper DTO is more appropriate.
11. Avoid giant service classes.
12. Avoid overengineering.

Do not introduce interfaces for every class automatically.

Introduce abstractions when they provide meaningful benefits such as replaceable implementations, testability, clear contracts, or module boundaries.

Code must be understandable by another senior developer who takes over the project.

---

# 13. AUDIT LOGGING & OBSERVABILITY

Review logging and audit trails for security-sensitive operations.

Important events:

- Successful login.
- Failed login.
- Logout.
- Session revocation.
- Password change.
- Password reset.
- Email verification.
- Role assignment.
- Role revocation.
- Permission-sensitive operations.

Ensure:

- No password or raw token is logged.
- Audit events contain sufficient context.
- Sensitive personal information is minimized.
- Trace ID is propagated correctly.
- Logs are structured where practical.
- Authentication failures do not expose sensitive information.
- Database audit records remain transactionally consistent when required.

Do not confuse operational logs with security audit records.

---

# 14. TESTING REQUIREMENTS

Do not consider the module production-ready without automated tests.

Create or improve tests for:

## Unit tests

- Service business logic.
- Password workflows.
- JWT validation.
- Token generation.
- Refresh token rotation.
- Session lifecycle.
- RBAC business rules.
- Rate limiting.
- Error handling.

## Integration tests

- Registration.
- Login.
- Email verification.
- Refresh.
- Logout.
- Password reset.
- Password change.
- Protected endpoint access.
- Role assignment.
- Role revocation.
- Database constraints.
- Transaction rollback.

## Security tests

- Missing authentication.
- Invalid JWT.
- Expired JWT.
- Invalid signature.
- Wrong token type.
- Insufficient permissions.
- Expired refresh token.
- Refresh token reuse.
- Brute-force protection.
- Privilege escalation attempts.
- Self-role modification.
- Protected role manipulation.
- Concurrent refresh requests.
- Concurrent Super Admin revocation attempts.

Use realistic PostgreSQL integration testing where database behavior matters.

Do not rely exclusively on H2 for PostgreSQL-specific locking, constraints, or SQL behavior.

All tests must be deterministic and independent of external email providers.

---

# 15. CONFIGURATION & DEPLOYMENT READINESS

Review application configuration.

Requirements:

- Separate local, test, staging, and production configuration.
- Use environment variables for sensitive values.
- Never commit real credentials.
- Validate required production properties during startup.
- Do not silently fall back to insecure secrets.
- Configure database connection pooling appropriately.
- Configure mail provider settings.
- Configure CORS origins explicitly.
- Configure JWT key material securely.
- Review logging levels.
- Configure health checks.
- Review graceful shutdown.
- Ensure Flyway migration execution is controlled.
- Document required environment variables.

Production startup must fail safely when critical security configuration is invalid or missing.

Provide an environment configuration example without real secrets.

---

# 16. IMPLEMENTATION WORKFLOW

Follow these phases in order.

## PHASE 1 — PROJECT DISCOVERY

Inspect the entire project.

Identify:

- Existing modules.
- Dependencies.
- Authentication architecture.
- Database schema.
- Existing functionality.
- Existing security decisions.
- Configuration.
- Tests.

Do not modify files yet.

## PHASE 2 — PRODUCTION READINESS AUDIT

Produce a structured audit report.

Classify findings:

- CRITICAL: Immediate security or data-integrity risk.
- HIGH: Serious production issue.
- MEDIUM: Maintainability, correctness, or reliability issue.
- LOW: Minor improvement.
- GOOD: Existing implementation that should be preserved.

For each finding provide:

- File path.
- Existing behavior.
- Problem.
- Impact.
- Recommended solution.
- Whether a database migration is required.

Avoid reporting hypothetical issues as confirmed vulnerabilities.

## PHASE 3 — ARCHITECTURE REVIEW

Present:

- Current architecture.
- Recommended architecture.
- Required file changes.
- Files to create.
- Files to modify.
- Files to remove, if justified.
- Dependency changes.
- Database migration changes.
- Backward compatibility risks.

Preserve the current package conventions unless there is a strong reason to change them.

## PHASE 4 — IMPLEMENTATION

Implement the approved improvements.

Prioritize:

1. Critical security vulnerabilities.
2. Authentication correctness.
3. Session and token consistency.
4. Transactional integrity.
5. Authorization correctness.
6. Database integrity.
7. Exception handling.
8. API consistency.
9. Code quality.
10. Documentation.

When modifying a file, inspect its callers and dependencies first.

Do not generate isolated snippets that are incompatible with the actual project.

Update all affected files consistently.

## PHASE 5 — VERIFICATION

Run:

- Build.
- Compilation.
- Unit tests.
- Integration tests.
- Security tests.
- Database migration validation.
- Static analysis when available.

Fix regressions introduced by your changes.

Do not claim a test passed unless you actually executed it.

If execution is unavailable, clearly report the unverified items.

## PHASE 6 — FINAL REPORT

Provide:

1. Overall production readiness assessment.
2. Security findings and resolutions.
3. Architecture improvements.
4. Final folder structure.
5. Files created.
6. Files modified.
7. Files removed and reasons.
8. Database migration changes.
9. API behavior changes.
10. Test results.
11. Remaining risks.
12. Required production environment variables.
13. Deployment checklist.

Clearly distinguish completed work from recommended future improvements.

---

# 17. FINAL ENGINEERING PRINCIPLES

These principles override stylistic preferences.

- Security must never be sacrificed for convenience.
- Simplicity is preferred over unnecessary complexity.
- Correctness is more important than code brevity.
- Explicit behavior is preferred over hidden magic.
- Consistency is preferred over isolated clever solutions.
- Every abstraction must have a reason.
- Every transaction must have a clear boundary.
- Every public API must have predictable semantics.
- Every sensitive operation must have appropriate authorization.
- Every critical security decision must be documented.
- Every important behavior must be testable.
- Every migration must be safe for existing data.
- Every module must be understandable and maintainable by another engineer.

Do not attempt to make the project look sophisticated by adding unnecessary design patterns, layers, interfaces, or dependencies.

The goal is not to produce the largest architecture.

The goal is to deliver a secure, clean, maintainable, extensible, production-ready Base Auth Module that can be confidently reused across multiple general-purpose web and mobile applications.

**Start with PHASE 1. Inspect the actual repository before making any changes.**


#Tạo super admin đầu tiên bằng script/biến môi trường, không seed mật khẩu trong migration.