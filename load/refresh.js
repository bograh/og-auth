// Token refresh (§9.1: < 30 ms p99, >= 2,000 refreshes/s per 4-vCPU node).
// Users sign in during setup, so the measured phase is refresh alone: each
// VU owns one session and rotates its refresh token on every iteration.
import http from "k6/http";
import { check } from "k6";

import { BASE, headers, signInMany } from "./lib.js";

const MAX_VUS = Number(__ENV.MAX_VUS || 400);

export const options = {
  setupTimeout: "5m",
  scenarios: {
    refresh: {
      executor: "constant-arrival-rate",
      rate: Number(__ENV.RATE || 2000),
      timeUnit: "1s",
      duration: __ENV.DURATION || "60s",
      preAllocatedVUs: Math.min(200, MAX_VUS),
      maxVUs: MAX_VUS,
    },
  },
  thresholds: {
    "http_req_duration{name:refresh}": ["p(99)<30"],
    "checks{name:refresh}": ["rate>0.999"],
  },
  summaryTrendStats: ["avg", "p(50)", "p(95)", "p(99)", "max"],
};

export function setup() {
  return { tokens: signInMany(MAX_VUS) };
}

let refreshToken = null;

export default function (data) {
  if (refreshToken === null) refreshToken = data.tokens[__VU - 1];
  const res = http.post(`${BASE}/v1/token/refresh`, JSON.stringify({ refresh_token: refreshToken }),
    { headers: headers(), tags: { name: "refresh" } });
  if (check(res, { refreshed: (r) => r.status === 200 }, { name: "refresh" })) {
    refreshToken = res.json("refresh_token");
  }
}
