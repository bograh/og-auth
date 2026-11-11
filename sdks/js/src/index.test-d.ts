import { expectTypeOf, test } from "vitest";

import type { paths, Problem, Schemas } from "./index";

// Guards the wiring between api/openapi.yaml and the generated types: if the
// spec renames or drops these, the SDK must be updated deliberately.
test("readiness response shape", () => {
  type Ready = paths["/readyz"]["get"]["responses"]["200"]["content"]["application/json"];
  expectTypeOf<Ready["status"]>().toEqualTypeOf<"ok" | "unavailable">();
  expectTypeOf<Ready["checks"]["postgres"]>().toEqualTypeOf<"ok" | "fail">();
});

test("sign-in returns tokens, an MFA challenge, or an enrollment challenge", () => {
  type Result =
    paths["/v1/signin/password"]["post"]["responses"]["200"]["content"]["application/json"];
  expectTypeOf<Result>().toEqualTypeOf<Schemas["AuthTokens"] | Schemas["MfaRequired"] | Schemas["MfaEnrollmentRequired"]>();
  expectTypeOf<Schemas["AuthTokens"]["access_token"]>().toBeString();
  // Browser apps get the refresh token as a cookie, so it is optional here.
  expectTypeOf<Schemas["AuthTokens"]["refresh_token"]>().toEqualTypeOf<string | undefined>();
});

test("problem details", () => {
  expectTypeOf<Problem["status"]>().toBeNumber();
  expectTypeOf<Problem["code"]>().toEqualTypeOf<string | undefined>();
});
