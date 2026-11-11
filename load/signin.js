// Password sign-in (§9.1: < 100 ms p99 server time, excluding argon2).
// Run it twice: with production argon2 settings, to see what users feel,
// and with OGAUTH_SECURITY_ARGON2_* turned down, to see everything else.
import http from "k6/http";
import { check } from "k6";

import { APP_ID, BASE, PASSWORD, USERS, email, headers } from "./lib.js";

export const options = {
  scenarios: {
    signin: {
      executor: "constant-arrival-rate",
      // argon2 at production cost (64 MiB, 3 passes) is deliberately slow:
      // about 8 sign-ins/s on 4 laptop CPUs. Above that, requests queue.
      rate: Number(__ENV.RATE || (__ENV.ARGON2 === "cheap" ? 200 : 8)),
      timeUnit: "1s",
      duration: __ENV.DURATION || "60s",
      preAllocatedVUs: Number(__ENV.VUS || 100),
      maxVUs: Number(__ENV.MAX_VUS || 300),
    },
  },
  thresholds: {
    "checks{name:signin}": ["rate>0.999"],
  },
  summaryTrendStats: ["avg", "p(50)", "p(95)", "p(99)", "max"],
};

// USERS (5,000 by default) accounts: enough that the per-account limit
// (5 sign-ins a minute) stays out of the numbers.
export default function () {
  const res = http.post(`${BASE}/v1/signin/password`, JSON.stringify({ app_id: APP_ID, email: email(Math.floor(Math.random() * USERS)), password: PASSWORD }),
    { headers: headers(), tags: { name: "signin" } });
  check(res, { "signed in": (r) => r.status === 200 && r.json("access_token") !== undefined }, { name: "signin" });
}
