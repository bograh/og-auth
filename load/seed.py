#!/usr/bin/env python3
"""Prepares a fresh Og-Auth for load tests and prints the app ID.

An operator signs in over the API and turns on two-step verification (the
Admin API requires it), creates a native app and one template user. The
other test users are copied from the template in SQL by run-local.sh, so
seeding thousands of users costs one password hash, not thousands.
"""

import base64
import hashlib
import hmac
import json
import struct
import sys
import time
import urllib.request

DASHBOARD_APP = "00000000-0000-7000-8000-00000000da5b"


def post(base: str, path: str, body: dict, token: str | None = None) -> dict:
    req = urllib.request.Request(base + path, data=json.dumps(body).encode(), method="POST")
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(req, timeout=120) as res:
        raw = res.read()
        return json.loads(raw) if raw else {}


def totp(secret: str) -> str:
    key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    mac = hmac.new(key, struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF) % 1_000_000)


def main() -> None:
    base, operator, operator_password, template, password = sys.argv[1:6]
    token = post(base, "/v1/signin/password", {"app_id": DASHBOARD_APP, "email": operator, "password": operator_password})["access_token"]
    enroll = post(base, "/v1/me/mfa/totp", {}, token)
    post(base, f"/v1/me/mfa/totp/{enroll['factor_id']}/confirm", {"code": totp(enroll["secret"])}, token)
    app = post(base, "/v1/admin/apps", {"name": "load-test", "type": "native"}, token)
    post(base, "/v1/admin/users", {"email": template, "password": password, "email_verified": True}, token)
    print(app["id"])


if __name__ == "__main__":
    main()
