# Host audit
Windows 11, CloudWatchtower under the current user home. Unborn master, no commits. Untracked .gitignore and empty README and scripts/log_analyzer.py. Existing .venv Python 3.14.2 with pip only. System alias inaccessible in sandbox. Node 24.13.0, npm 11.6.2. Docker 29.1.3 and Compose 5.0.0 desktop installed, engine pipe absent. Terraform absent from PATH. About 3.2 GiB RAM free of 15.7 and 400 GB disk free. netstat showed no listeners on 5173, 8000 or 5432.
AWS CLI 2.44.8 under Program Files/Amazon/AWSCLIV2. Host profile present. STS and bounded Mumbai lookup exited 0 with two events. No payloads shown. This establishes read access at audit time only.

## Phase 2 settings

The host reads variables from the process environment. The example lists safe defaults. In live mode, AWS_PROFILE names an existing host profile. DATABASE_URL, if provided, belongs in the backend environment. Store real connection strings in a private shell or trusted secret store. [Example environment](../.env.example)

| Setting | Default | Effect |
| --- | --- | --- |
| MODE | demo | Selects mode-scoped records and routing behavior |
| AWS_PROFILE | cloudwatchtower | Existing profile used by the backend |
| REGIONS / EXPECTED_REGIONS | ap-south-1 / configured regions | Collection and regional posture coverage / unusual activity baseline |
| CLOUDTRAIL_AUTO_POLL / INTERVAL | 0 / 300 seconds | Opt-in background collection / minimum interval is 60 seconds |
| CLOUDTRAIL_LIMIT | 200 | Record budget for a regional pass, up to 10000; a resumed page retains its original size |
| CLOUDTRAIL_INITIAL_HOURS / CLOUDTRAIL_OVERLAP_MINUTES | 24 / 15 | Initial lookback / replay overlap for completed incremental windows |
| IAM_KEY_MAX_AGE_DAYS | 90 | Active keys at least this old fail the age check |
| WINDOW / LIMIT_34 | 600 seconds / 3 | Correlation window / repeated console failure threshold |
| SESSION_COOKIE_SECURE / APP_ORIGIN | 0 / unset | Enable Secure cookies / add a trusted HTTPS origin and automatically enable Secure cookies |
| DATABASE_URL | sqlite:///tower.db | Mode-scoped SQL database, relative to the backend working directory for SQLite |
| TEST_DATABASE_URL | unset | Optional empty disposable PostgreSQL database for one test run |

## Phase 3 settings

| Setting | Default | Effect |
| --- | --- | --- |
| CLOUDTRAIL_RETRY_ATTEMPTS | 5 | Maximum attempts for a retryable lookup, bounded from 1 to 8 |
| OIDC_ISSUER / OIDC_CLIENT_ID | unset | Optional single HTTPS identity-provider issuer and its registered client ID |
| OIDC_CLIENT_SECRET | unset | Backend-only secret for a confidential OIDC client |
| OIDC_SIGNING_ALGORITHM | RS256 | Expected asymmetric ID-token signing algorithm |
| OIDC_ANALYST_GROUP | unset | Trusted groups claim value that grants the federated analyst role |
| AUDIT_KEY_FILE | backend/.audit.key | Backend-only path for the 32-byte audit key in hexadecimal |
| AUDIT_HMAC_KEY | unset | Alternative backend-only key supplied through the process environment |
| BENCHMARK_DATABASE_URL | unset | Dedicated empty database for the benchmark, with disposable SQLite by default |

Use the same audit key for writers and verifiers sharing a database. Store OIDC and audit secrets outside frontend configuration. [Authentication and audit setup](AUTHENTICATION_AND_AUDIT.md)
