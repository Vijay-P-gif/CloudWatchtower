"""One configured OpenID Connect provider and single-use browser transactions."""

import hashlib
import hmac
import os
import secrets
from dataclasses import dataclass, field
from datetime import timedelta
from urllib.parse import urlsplit

from authlib.integrations.httpx_client import OAuth2Client
from authlib.oidc.core import CodeIDToken
from joserfc import jwt
from joserfc.jwk import KeySet
from sqlalchemy import select

import store
from audit_log import append
from schema import identities, oidc_flows, sessions, users

COOKIE = "tower_oidc"
FLOW_AGE = 300
SIGNATURES = ("RS256", "PS256", "ES256", "EdDSA")


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def https_endpoint(value):
    parts = urlsplit(value)
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username is not None
        or parts.fragment
    ):
        raise ValueError("Expected an HTTPS provider URI")
    return value


@dataclass(frozen=True)
class Provider:
    issuer: str
    client_id: str
    origin: str
    secret: str = field(default="", repr=False)
    algorithm: str = "RS256"
    analyst_group: str = ""

    @property
    def callback(self):
        return self.origin + "/api/oidc/callback"


def provider():
    if not os.getenv("OIDC_ISSUER"):
        return None
    config = Provider(
        https_endpoint(os.environ["OIDC_ISSUER"]),
        os.environ["OIDC_CLIENT_ID"],
        os.getenv("APP_ORIGIN") or "http://127.0.0.1:5173",
        os.getenv("OIDC_CLIENT_SECRET", ""),
        os.getenv("OIDC_SIGNING_ALGORITHM", "RS256"),
        os.getenv("OIDC_ANALYST_GROUP", ""),
    )
    if (
        not config.client_id
        or config.algorithm not in SIGNATURES
        or urlsplit(config.issuer).query
    ):
        raise ValueError("Invalid OIDC configuration")
    return config


def oauth_client(config):
    return OAuth2Client(
        config.client_id,
        config.secret or None,
        token_endpoint_auth_method="client_secret_basic" if config.secret else "none",
        redirect_uri=config.callback,
        scope="openid profile",
        code_challenge_method="S256",
        timeout=8,
        follow_redirects=False,
    )


def discover(client, config):
    response = client.request(
        "GET",
        config.issuer.rstrip("/") + "/.well-known/openid-configuration",
        withhold_token=True,
    )
    response.raise_for_status()
    metadata = response.json()
    if metadata.get("issuer") != config.issuer:
        raise ValueError("Discovery issuer mismatch")
    for key in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        https_endpoint(metadata[key])
    if config.algorithm not in metadata.get(
        "id_token_signing_alg_values_supported", ()
    ):
        raise ValueError("Provider does not advertise the required signing algorithm")
    if (
        "code_challenge_methods_supported" in metadata
        and "S256" not in metadata["code_challenge_methods_supported"]
    ):
        raise ValueError("Provider does not advertise S256")
    return metadata


def begin(config):
    browser, nonce, verifier, state = (secrets.token_urlsafe(48) for _ in range(4))
    with oauth_client(config) as client:
        metadata = discover(client, config)
        url, _ = client.create_authorization_url(
            metadata["authorization_endpoint"],
            state=state,
            nonce=nonce,
            code_verifier=verifier,
        )
    with store.engine.begin() as c:
        c.execute(oidc_flows.delete().where(oidc_flows.c.expires <= store.clock()))
        store.add(
            c,
            oidc_flows,
            browser=digest(browser),
            expires=(store.now() + timedelta(seconds=FLOW_AGE)).isoformat(),
            data=dict(
                state=state,
                nonce=nonce,
                verifier=verifier,
                issuer=config.issuer,
                client=config.client_id,
                origin=config.origin,
                mode=store.mode,
            ),
        )
    return url, browser


def consume(config, browser, state):
    if not browser or len(browser) > 128 or not state or not state.isascii():
        raise ValueError("Missing login transaction")
    with store.engine.begin() as c:
        row = c.execute(
            oidc_flows.delete()
            .where(
                oidc_flows.c.browser == digest(browser),
                oidc_flows.c.expires > store.clock(),
            )
            .returning(oidc_flows.c.data)
        ).first()
    flow = row.data if row else {}
    if (
        not hmac.compare_digest(flow.get("state", ""), state)
        or flow.get("issuer") != config.issuer
        or flow.get("origin") != config.origin
        or flow.get("client") != config.client_id
        or flow.get("mode") != store.mode
    ):
        raise ValueError("Invalid login transaction")
    return flow


def exchange(config, flow, code):
    with oauth_client(config) as client:
        metadata = discover(client, config)
        token = client.fetch_token(
            metadata["token_endpoint"],
            grant_type="authorization_code",
            code=code,
            code_verifier=flow["verifier"],
        )
        raw_id = token["id_token"]
        if len(raw_id) > 16384:
            raise ValueError("Oversized ID token")
        # The access token is never forwarded to the discovery or JWKS endpoint.
        response = client.request("GET", metadata["jwks_uri"], withhold_token=True)
        response.raise_for_status()
        keys = KeySet.import_key_set(response.json())
    decoded = jwt.decode(raw_id, keys, algorithms=[config.algorithm])
    claims = CodeIDToken(
        decoded.claims,
        decoded.header,
        {"iss": {"essential": True, "value": config.issuer}},
        {
            "nonce": flow["nonce"],
            "client_id": config.client_id,
            "access_token": token.get("access_token"),
        },
    )
    claims.validate(leeway=30)
    subject = claims["sub"]
    if (
        not isinstance(subject, str)
        or not 1 <= len(subject) <= 255
        or claims["exp"] <= store.now().timestamp()
    ):
        raise ValueError("Unusable identity")
    return claims


def principal(c, config, claims):
    subject = claims["sub"]
    groups = claims.get("groups")
    role = (
        "analyst"
        if config.analyst_group
        and isinstance(groups, list)
        and config.analyst_group in groups
        else "viewer"
    )
    name = "oidc-" + digest(config.issuer + "\x00" + subject)[:27]
    # Serialize identity provisioning across modes in databases where users are shared.
    if c.dialect.name == "postgresql":
        c.exec_driver_sql("SELECT pg_advisory_xact_lock(26072403)")
    else:
        store.lock_scope(c)
    user = c.execute(
        select(users)
        .join(identities)
        .where(
            identities.c.issuer == config.issuer,
            identities.c.subject == subject,
        )
    ).first()
    if user and not user.active:
        return None
    if not user:
        identifier = store.add(c, users, username=name, role=role, password=None)
        store.add(
            c, identities, owner=identifier, issuer=config.issuer, subject=subject
        )
        append(c, name, "Provision federated user", actorId=identifier, role=role)
    else:
        identifier = user.id
        if user.role != role:
            c.execute(users.update().where(users.c.id == identifier).values(role=role))
            c.execute(sessions.delete().where(sessions.c.owner == identifier))
            append(
                c,
                name,
                "Federated role changed",
                actorId=identifier,
                fromRole=user.role,
                role=role,
            )
    return c.execute(select(users).where(users.c.id == identifier)).one()
