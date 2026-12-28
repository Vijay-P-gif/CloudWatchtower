# Security boundaries

Use CloudWatchtower on a trusted local machine and keep the local launcher bound to loopback. Separate demo from live accounts and use distinct databases for different authorization groups. Protect the SQL database, exports, test artifacts and configuration using OS permissions and encryption. Keep sensitive free text out of case titles and notes.

Local logins use Argon2 passwords and expiring server-side session digests. Signing in again rotates the current session. Signing out revokes it. HTTP-only, SameSite Strict cookies, request origin validation and a custom header protect browser sessions. A configured HTTPS origin enables Secure cookies. The API enforces administrator, analyst and viewer roles, validates mutations and applies process-local rate limits.

The backend uses AWS credential resolution locally and forwards minimized event metadata to the browser. Hashes are stable pseudonyms for correlation. Treat live metadata as confidential. The AWS policy example covers read-only collection. The sample policy should be scoped to authorized entities before use. [AWS policy and coverage](docs/AWS_SETUP.md)

Audit records are append-only under ordinary database operations. New rows are HMAC-chained using a separately protected key. Record a verified chain head outside the database to help detect rollback. Database ownership, access to the signing key, and protection of that external anchor define the audit trust boundary. Legacy records are unsigned. Retention is advisory. [Authentication and audit operations](docs/AUTHENTICATION_AND_AUDIT.md)

Federated authentication is opt-in. The backend uses an exact configured issuer, PKCE S256, single-use state, nonce and signature validation. The default federated role is Viewer. Local administrators can manage access and role changes revoke existing database sessions. Keep Vite and FastAPI on loopback for local development.
