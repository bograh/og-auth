/**
 * @og-auth/js — framework-agnostic browser SDK for Og-Auth.
 *
 * The client (sign-in, silent refresh, fetch wrapper) lands in Phase 1. For
 * now this package exposes the API types generated from `api/openapi.yaml`,
 * which the client and the dashboard build on.
 */
export type { components, operations, paths } from "./generated/api";

import type { components } from "./generated/api";

/** Schemas from the OpenAPI spec, by name. */
export type Schemas = components["schemas"];

/** An RFC 9457 problem response returned by every failing endpoint. */
export type Problem = Schemas["Problem"];
