# Remediation plan

## Completed in this change

1. **JWT algorithm confusion** – Removed acceptance of the unsigned `none` algorithm. JWT verification now accepts only the configured HS256 algorithm.
2. **SQL injection and cross-tenant search exposure** – Replaced string interpolation with SQLAlchemy bound parameters and scoped search results to the authenticated owner.
3. **Broken object-level authorization** – The scan detail and share-link creation paths verify that the scan belongs to the authenticated user.
4. **Credential exposure** – Removed passwords from authentication logs and moved signing/database/service configuration to environment variables. Historical starter credentials must be rotated because they existed in source control.
5. **Information disclosure** – Generic exception responses no longer include stack traces or exception details.
6. **Shared report feature** – Uses cryptographically random URL-safe tokens, stores only a SHA-256 digest, enforces 24-hour expiry, and supports optional bcrypt password verification.

## Residual risks and deferred work

| Risk | Why deferred | Residual risk | Compensating control / next action |
|---|---|---|---|
| Webhook SSRF in the Node service | The assignment states no Node service changes are required; changing webhook semantics needs explicit destination policy and product requirements. | A registered webhook may target internal or metadata endpoints. | Restrict notification-service egress at the network layer; implement DNS/IP validation and destination allowlisting before production. |
| Notification `/notify` caller authentication | Requires coordinated rollout of a shared service identity and secret rotation across both services. | An attacker with network reachability may trigger notification dispatch. | Keep the service private behind NetworkPolicy/security groups; add HMAC or mTLS authentication and rotate the original hardcoded key. |
| SQLite local database | Kept for the starter prototype and local tests. | No production-grade concurrency, backup, or managed encryption guarantees. | Use managed PostgreSQL with TLS, private networking, backups and least-privilege credentials. |
| Rate limiting and account lifecycle controls | Outside the bounded feature scope. | Password guessing and token abuse remain possible. | Add rate limiting, MFA/SSO, account lockout policy, audit events and monitoring. |
| CORS trusted-origin policy | No browser frontend origin was specified. | Browser integrations need an explicit allowlist. | Configure exact trusted origins at deployment rather than reflecting arbitrary origins. |

## Operational requirements

- Rotate all credentials and signing keys found in the starter repository.
- Use a secrets manager and workload identity; do not put secrets in Helm values or GitHub files.
- Review actual CI JSON reports and triage every critical/high item.
- Add dependency update automation and scheduled image rebuilds.
- Conduct a penetration test before external production exposure.
