// Shared helpers for the k6 scenarios. run-local.sh seeds the server
// before k6 starts: APP_ID is a native app, and USERS accounts named
// load-<i>@example.com share the password below.
import http from "k6/http";

export const BASE = __ENV.OGAUTH_URL || "http://localhost:8080";
export const APP_ID = __ENV.APP_ID;
export const USERS = Number(__ENV.USERS || 5000);
export const PASSWORD = "load-test-user-pass-1";

export function email(i) {
  return `load-${i % USERS}@example.com`;
}

// Requests come through 127.0.0.1, a trusted proxy in the load setup, so a
// spread of client addresses keeps per-IP rate limits out of the numbers.
export function clientIP() {
  return `10.${(Math.random() * 250) | 0}.${(Math.random() * 250) | 0}.${1 + ((Math.random() * 250) | 0)}`;
}

export function headers(extra = {}) {
  return { "Content-Type": "application/json", "X-Forwarded-For": clientIP(), ...extra };
}

/** Signs `count` users in, 50 at a time, and returns their refresh tokens. */
export function signInMany(count) {
  const tokens = [];
  for (let i = 0; i < count; i += 50) {
    const batch = [];
    for (let j = i; j < Math.min(i + 50, count); j++) {
      batch.push({
        method: "POST",
        url: `${BASE}/v1/signin/password`,
        body: JSON.stringify({ app_id: APP_ID, email: email(j), password: PASSWORD }),
        params: { headers: headers(), tags: { name: "setup" }, timeout: "120s" },
      });
    }
    for (const res of http.batch(batch)) {
      if (res.status !== 200) throw new Error(`sign-in: ${res.status} ${res.body}`);
      tokens.push(res.json("refresh_token"));
    }
  }
  return tokens;
}
