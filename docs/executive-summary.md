# Executive Summary

VulnTracker began as an internal prototype and was not ready to hold sensitive customer vulnerability information or expose reports to outside stakeholders. Several weaknesses could have allowed users to access other customers' findings, misuse authentication, or expose technical details. The changes in this delivery reduce those risks and add a controlled way to share an individual report for a limited time.

## Security posture before and after

The starter version contained hardcoded credentials, unsafe query construction, incomplete record ownership checks, permissive token validation, and error responses that revealed internal details. The updated API restricts token verification, scopes scan access to the owner, uses parameterized search, removes passwords from logs, and avoids returning stack traces. Shared links use random tokens, expire after 24 hours, and can require a password.

The service is packaged in a non-root container with a health check. The Helm chart defines resource limits, a restricted service type, pod security settings, a network policy, and secret retrieval through an external secrets operator.

## Top three remaining risks

1. **Webhook destination abuse:** the notification service still needs destination allowlisting and server-side request forgery protections. Until then, outbound network access must be tightly restricted.
2. **Internal notification authentication:** service-to-service authentication and coordinated key rotation remain necessary before the notification endpoint is exposed beyond a trusted network.
3. **Production data platform:** SQLite is retained for local development and tests. Production should use a managed database with private connectivity, encryption, backups and monitoring.

## Recommended next steps

1. Rotate all credentials that appeared in the starter repository.
2. Deploy only into a private network and configure the external secrets integration with workload identity.
3. Replace SQLite with managed PostgreSQL and validate backup restoration.
4. Complete webhook SSRF protections and authenticated service-to-service calls.
5. Run the CI security scans, review their actual JSON results, fix critical/high findings, and arrange an independent penetration test before launch.

This delivery improves the prototype's baseline security, but it should not be considered production-approved until the remaining risks and operational prerequisites are addressed.
