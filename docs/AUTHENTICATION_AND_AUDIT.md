# Authentication and audit operations

## Local sign-in and roles

The Windows launcher sets up the first local administrator in an empty database. If you run the API independently, create a local user interactively from the backend directory with `..\.cw\Scripts\python.exe store.py localadmin admin`. The administrator can create or disable local users, change their roles, manage detection settings, and start AWS monitoring jobs. User access changes revoke existing sessions. The API protects the last active local administrator from demotion or deactivation.

Analysts can manage cases and findings. Viewers can read monitoring data and authorized reports. Administrators can inspect raw audit records and run the verifier. Analysts and viewers can read the incident-specific history attached to cases they can access.

## Optional OpenID Connect

Configure an already authorized identity provider or a local development provider that supports Authorization Code with PKCE S256. Use a confidential client with the configured client secret or a public client with PKCE. Register the exact callback URL below for a provider that permits the loopback HTTP redirect. With an HTTPS application origin, register that origin followed by `/api/oidc/callback`. The provider's issuer, discovery endpoints and JWKS endpoints use HTTPS.

~~~powershell
Set-Location 'C:\Users\Vijay P\CloudWatchtower'
$env:OIDC_ISSUER = '<exact HTTPS issuer>'
$env:OIDC_CLIENT_ID = '<registered client ID>'
$env:OIDC_SIGNING_ALGORITHM = 'RS256'
# Optional when the provider supplies a trusted groups claim
$env:OIDC_ANALYST_GROUP = '<approved analyst group>'
.\.cw\Scripts\python.exe scripts\local.py
~~~

The default callback is `http://127.0.0.1:5173/api/oidc/callback`. Run the local dashboard on that hostname when testing the default. For confidential clients inject `OIDC_CLIENT_SECRET` in the private backend process environment. Leave `OIDC_ISSUER` unset to use local sign-in only. `APP_ORIGIN` accepts an HTTPS origin and activates Secure session cookies.

The application stores the verifier, state and nonce in a single-use server-side transaction for up to five minutes. A short-lived HTTP-only browser cookie binds the callback to the correct transaction. Authlib handles the authorization and token exchange. JOSERFC and Authlib validate the token signature and OIDC claims, using the configured issuer, client ID, expected algorithm and nonce. The provider subject and issuer map to a pseudonymous local account. Verified group claims can provision an analyst. Other users start as viewers. Federated roles are refreshed at sign-in and the application reserves administrator access for local accounts. Logout revokes the application session. The identity provider controls its own SSO session and logout policy. [Authlib client documentation](https://docs.authlib.org/en/stable/oauth2/client/http/index.html) · [OAuth security best current practice](https://www.rfc-editor.org/rfc/rfc9700.html)

## Audit signing key

The local default key is generated in `backend/.audit.key` on the first audited operation. Docker Compose stores its key in the dedicated named volume. For shared deployments, point `AUDIT_KEY_FILE` at a protected file containing 32 bytes encoded as 64 hexadecimal characters. The alternative is an injected `AUDIT_HMAC_KEY`. All processes writing a database must share its correct key. Back up the key separately from the database. Limit read and write access using the operating system's access controls.

The verifier reports the number of signed and unsigned legacy records, whether verification passed, and the latest chain head. Run it with the same database and key settings as the backend.

~~~powershell
Set-Location 'C:\Users\Vijay P\CloudWatchtower\backend'
..\.cw\Scripts\python.exe audit_log.py
..\.cw\Scripts\python.exe audit_log.py --expected-head '<trusted-previous-head>'
~~~

Store a verified head in a separately protected location. Passing that older head verifies it is still present in the chain. A removed suffix after the last saved anchor can escape detection. Legacy records remain unsigned. Database triggers block ordinary update, replace and delete operations. An owner with control of database triggers and the key is inside the trust boundary. HMAC provides integrity and uses a shared signing and verification key. Access control and backups remain necessary. Protect audit records and keys as separate assets.
