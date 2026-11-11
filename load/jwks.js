// The JWKS endpoint SDKs fetch keys from. It is cacheable, so this measures
// the worst case: every request reaching the server.
import http from "k6/http";
import { check } from "k6";

import { BASE } from "./lib.js";

export const options = {
  scenarios: {
    jwks: {
      executor: "constant-arrival-rate",
      rate: Number(__ENV.RATE || 3000),
      timeUnit: "1s",
      duration: __ENV.DURATION || "30s",
      preAllocatedVUs: 100,
      maxVUs: 300,
    },
  },
  thresholds: { "checks{name:jwks}": ["rate>0.999"] },
  summaryTrendStats: ["avg", "p(50)", "p(95)", "p(99)", "max"],
};

export default function () {
  const res = http.get(`${BASE}/.well-known/jwks.json`, { tags: { name: "jwks" } });
  check(res, { "keys": (r) => r.status === 200 && r.json("keys").length > 0 }, { name: "jwks" });
}
