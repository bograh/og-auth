import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from ogauth import OgAuthError, require_permission, require_recent_auth, require_role, require_scope
from ogauth.testing import FakeIssuer


def test_verifies_a_token_and_exposes_its_claims() -> None:
    iss = FakeIssuer()
    v = iss.verifier("app-1")
    c = v.verify(
        iss.token(
            sub="u1",
            roles=["admin"],
            perms=["billing:read"],
            org_id="o1",
            pid="p1",
            act={"sub": "op-1"},
            acr="aal2",
            amr=["pwd", "mfa"],
            tenant="t-42",
        )
    )
    assert (c.subject, c.audience, c.org_id, c.project_id, c.acr) == ("u1", "app-1", "o1", "p1", "aal2")
    assert c.has_role("admin") and c.has_permission("billing:read") and c.has_mfa() and c.impersonated
    assert c.custom == {"tenant": "t-42"}


@pytest.mark.parametrize(
    ("make", "why"),
    [
        (lambda i: i.token(aud="other-app"), "audience"),
        (lambda i: i.token(iss="https://evil.example"), "issuer"),
        (lambda i: i.token(ttl=-60), "expired"),
        (lambda i: i.token(header={"typ": "JWT"}), "an ID token is not an access token"),
        (lambda i: i.token(header={"alg": "none"}), "alg none"),
        (lambda i: i.token(header={"kid": "unknown"}), "unknown key"),
        (lambda i: i.token()[:-4] + "AAAA", "tampered signature"),
        (lambda i: FakeIssuer().token(), "signed by another key"),
        (lambda i: "not.a.jwt", "garbage"),
    ],
)
def test_rejects(make, why) -> None:  # type: ignore[no-untyped-def]
    iss = FakeIssuer()
    with pytest.raises(OgAuthError) as exc:
        iss.verifier("app-1").verify(make(iss))
    assert exc.value.status == 401, why


def test_tampered_payload_is_rejected() -> None:
    iss = FakeIssuer()
    tok = iss.token(roles=["user"])
    other = iss.token(roles=["admin"])
    forged = tok.split(".")[0] + "." + other.split(".")[1] + "." + tok.split(".")[2]
    with pytest.raises(OgAuthError):
        iss.verifier("app-1").verify(forged)


def test_es256_keys() -> None:
    import base64
    import json

    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    key = ec.generate_private_key(ec.SECP256R1())
    nums = key.public_key().public_numbers()

    def b64(b: bytes) -> str:
        return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

    jwks = {
        "keys": [
            {
                "kty": "EC",
                "crv": "P-256",
                "kid": "ec1",
                "x": b64(nums.x.to_bytes(32, "big")),
                "y": b64(nums.y.to_bytes(32, "big")),
            }
        ]
    }
    transport = httpx.MockTransport(lambda r: httpx.Response(200, json=jwks))
    from ogauth import Verifier

    v = Verifier("https://auth.test", "app-1", http=httpx.Client(transport=transport))
    now = int(time.time())
    h = b64(json.dumps({"alg": "ES256", "typ": "at+jwt", "kid": "ec1"}).encode())
    p = b64(
        json.dumps(
            {"iss": "https://auth.test", "aud": "app-1", "sub": "u", "sid": "s", "iat": now, "exp": now + 60}
        ).encode()
    )
    r, s = decode_dss_signature(key.sign(f"{h}.{p}".encode(), ec.ECDSA(hashes.SHA256())))
    assert v.verify(f"{h}.{p}.{b64(r.to_bytes(32, 'big') + s.to_bytes(32, 'big'))}").subject == "u"


def test_authorization_header_and_checks() -> None:
    iss = FakeIssuer()
    v = iss.verifier("app-1")
    with pytest.raises(OgAuthError) as exc:
        v.authenticate(None)
    assert exc.value.code == "unauthenticated"
    c = v.authenticate("Bearer " + iss.token(roles=["admin"]))
    assert require_role("admin")(c) is None
    denied = require_permission("x")(c)
    assert denied is not None and denied.status == 403
    assert require_recent_auth(300)(c) is None


def test_strict_mode_honours_revocations() -> None:
    iss = FakeIssuer()
    v = iss.verifier("app-1", strict=True, api_key="ogk_test", poll_interval=0.05)
    try:
        tok = iss.token(sid="sess-9")
        v.verify(tok)
        iss.revocations["sessions"] = [{"sid": "sess-9", "revoked_at": "2026-11-10T12:00:00Z"}]
        deadline = time.time() + 2
        while time.time() < deadline:
            try:
                v.verify(tok)
            except OgAuthError:
                break
            time.sleep(0.05)
        else:
            pytest.fail("revoked session still accepted")
        # The kill switch: tokens issued before global_valid_after are refused.
        iss.revocations = {"sessions": [], "users": [], "global_valid_after": "2999-01-01T00:00:00Z"}
        v.refresh_revocations()
        with pytest.raises(OgAuthError):
            v.verify(iss.token(sid="sess-10"))
    finally:
        v.close()


def test_strict_mode_fails_closed_when_stale() -> None:
    iss = FakeIssuer()
    clock = [time.time()]
    v = iss.verifier(
        "app-1", strict=True, api_key="ogk_test", poll_interval=3600, max_staleness=30, clock=lambda: clock[0]
    )
    try:
        tok = iss.token()
        v.verify(tok)
        clock[0] += 31
        with pytest.raises(OgAuthError) as exc:
            v.verify(tok)
        assert exc.value.status == 503 and exc.value.code == "revocation_unavailable"
    finally:
        v.close()


def test_machine_tokens_only_when_asked_for() -> None:
    iss = FakeIssuer()

    def machine(**over: Any) -> str:
        claims: dict[str, Any] = {
            "sid": "",
            "client_id": "client-1",
            "scope": "invoices:read invoices:write",
            **over,
        }
        sub = str(claims.pop("sub", "client-1"))
        return iss.token(sub=sub, aud="https://api.example.com", **claims)

    with pytest.raises(OgAuthError):
        iss.verifier("https://api.example.com").verify(machine())

    v = iss.verifier("https://api.example.com", accept_machine_tokens=True)
    c = v.verify(machine())
    assert c.is_machine and c.client_id == "client-1" and c.scopes == ("invoices:read", "invoices:write")
    assert require_scope("invoices:write")(c) is None
    denied = require_scope("users:delete")(c)
    assert denied is not None and denied.code == "insufficient_scope"
    for bad in (machine(sub="client-2"), machine(sid="sess-1"), iss.token(aud="https://api.example.com", sid="")):
        with pytest.raises(OgAuthError):
            v.verify(bad)
    assert not v.verify(iss.token(aud="https://api.example.com")).is_machine
