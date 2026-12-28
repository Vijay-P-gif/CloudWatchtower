# Troubleshooting
- Missing Python launcher in a restricted shell — use .cw/Scripts/python.exe directly.
- Port busy — inspect Get-NetTCPConnection -State Listen -LocalPort 5173,8000. Identify the process before stopping anything.
- Docker pipe absent — start Docker Desktop manually or use the host launcher.
- Empty demo after a week — widen the range to 720 hours or create a new demo database. Seed times are fixed at initialization.
- Empty live view — check latest job, selected region, account eligibility and date range. Renew the session manually when necessary.
- Permission error — confirm role, local origin and session expiry. Use the same hostname throughout.
- Report has no rows — reports use one or seven days independently of dashboard range.
- Wazuh disconnected — optional. A reachable port only confirms a listener.
- Dependency setup — use pip check in the new environment and npm ci in frontend. Do not share debug logs containing credentials.

## Phase 2 collection and posture

- **Capped** means more CloudTrail pages are available. The next incremental sync resumes the stored window. A filtered or explicitly dated lookup uses its own pagination. Increase CLOUDTRAIL_LIMIT if regional volume consistently exceeds the configured budget.
- **Partial** means the collector skipped malformed records. A partial window can advance its checkpoint so a malformed record cannot hold collection indefinitely. The region's last successful sync remains the last complete, unskipped window.
- **Unknown posture** means the resource check or underlying enumeration was incomplete. Check the displayed AWS status and whether your profile can read the required service in that region. An AWS entitlement issue requires review with the account owner. [AWS permissions](AWS_SETUP.md)
- If the live API cannot see the AWS profile, verify that the launcher runs under the profile owner. A restricted terminal can hide the host AWS config even when an ordinary shell can read it. Use the AWS sign-in workflow already approved for your account.
- If the session cookie is missing on the local HTTP dashboard, check whether APP_ORIGIN or SESSION_COOKIE_SECURE enabled Secure cookies. The default loopback startup uses HTTP. Use HTTPS when enabling Secure cookies.
- If Alembic cannot add the monitoring tables, verify the backend database role can create tables and indexes. Keep the existing database and review the configured URL before running migrations again.

## Phase 3 sign-in and auditing

- If federated sign-in fails, verify the exact issuer and callback URI, S256 support, signing algorithm, provider audience and clock synchronization.
- If verifying audit integrity fails after a database restore, check the key and compare with the separately recorded audit head. Keep the suspect database copy available for investigation.
- If a local sign-in returns 429, wait for the indicated retry window. Unlocking the provider or changing an AWS profile does not change the local login rate limit.
