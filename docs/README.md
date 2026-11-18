# Og-Auth documentation

The documentation is written in Markdown here. `make docs` builds it into a
site with Docusaurus (`website/`), together with an API reference rendered
from the OpenAPI file; the Docs workflow builds it on every change and can
publish it to GitHub Pages.

| Document | Contents |
|---|---|
| [Quickstart](quickstart.md) | From `docker compose up` to a protected Go API and a React sign-in page |
| [Demo apps](examples.md) | Acme Tasks, built with every SDK: try it in your browser, or run it locally |
| [Go SDK](sdk-go.md) | Token verification, strict mode, middleware (net/http, chi, gin, echo, fiber, gRPC), Admin API client |
| [JavaScript and React SDKs](sdk-js.md) | Components, hooks, token handling, passkeys, localization |
| [Node.js SDK](sdk-node.md) | Verification for Express, Fastify, Hono and edge runtimes |
| [Python SDK](sdk-python.md) | Verification for FastAPI and Django; Admin API client |
| [Next.js](nextjs.md) | Server components, route handlers and middleware |
| [Projects](projects.md) | Several isolated user pools in one deployment |
| [Hosted sign-in pages](hosted-pages.md) | Sign-in for non-React apps through standard OIDC |
| [OIDC provider](oidc-provider.md) | "Sign in with your product" for other apps |
| [Social sign-in](social-sign-in.md) | Google, GitHub, Microsoft, Apple and any OIDC provider; native apps |
| [Single sign-on](sso.md) | SAML 2.0 connections to enterprise identity providers |
| [Organizations and roles](organizations.md) | Multi-tenancy, RBAC, token claims, invitations |
| [Two-step verification policies](mfa-policies.md) | Requiring MFA per app, role or organization |
| [Machine-to-machine](machine-to-machine.md) | Client credentials tokens for services calling your APIs |
| [Webhooks](webhooks.md) | Events, signatures, delivery guarantees |
| [Hooks](hooks.md) | pre_sign_up and pre_token callouts; session limits |
| [Audit streaming](audit-streaming.md) | The audit log to a SIEM, over HTTP or into S3 |
| [Hosted mode](saas.md) | Running Og-Auth as a service: sign-up, workspaces, environments, plans |
| [Billing](billing.md) | Stripe subscriptions for hosted mode |
| [Platform console](platform-console.md) | The operators' view of every customer workspace |
| [Kubernetes](kubernetes.md) | The Helm chart |
| [Operations](operations.md) | Operator roles, account actions, emergencies, metrics, import/export |
| [Performance](performance.md) | Load tests and what they have shown |
| [Known gaps](gaps.md) | Where the build falls short of the PRD, and what to do about it |
| [Configuration](configuration.md) | Config file, environment overrides, master key |
| [API reference](../api/openapi.yaml) | Every endpoint, from `api/openapi.yaml` (OpenAPI 3.1) |
| [`PRD.md`](../PRD.md) | Product requirements |
