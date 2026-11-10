# Og-Auth

Self-hostable, developer-first authentication and user management: a single Go
binary backed by PostgreSQL and Redis, with first-party Go, TypeScript and React
SDKs and a React admin dashboard. Sessions are first-class — every session is
visible, attributable to a device, and revocable within seconds.

> **Status:** pre-alpha (Phase 0 — foundations). Not ready for production use.

See [PRD.md](PRD.md) for the full product requirements.

## Repository layout

| Path | Contents |
|---|---|
| `api/` | `openapi.yaml` — the API contract and source of truth for server stubs and SDK clients |
| `server/` | Go server (`og-auth` binary): API, migrations, key management |
| `sdks/go/` | Go SDK (`github.com/og-auth/og-auth-go`) |
| `sdks/js/` | Framework-agnostic browser SDK (`@og-auth/js`) |
| `sdks/react/` | React SDK (`@og-auth/react`) |
| `dashboard/` | React admin dashboard |
| `docs/` | Documentation |

## Quick start

```sh
cp .env.example .env          # then set OGAUTH_MASTER_KEY (see below)
docker compose up --build
curl localhost:8080/readyz
```

Generate a master key (used to encrypt signing keys and other secrets at rest):

```sh
openssl rand -base64 32
```

Mailpit (local email inbox) is at <http://localhost:8025>.

## Development

Requirements: Go 1.25+, Node 22+, pnpm, Docker (for integration tests).

```sh
make generate   # regenerate code from api/openapi.yaml and SQL queries
make lint       # golangci-lint + eslint + typecheck
make test       # unit + integration tests (needs Docker)
make vuln       # govulncheck + pnpm audit
```

## Security

Please report vulnerabilities privately — see [SECURITY.md](SECURITY.md).

## License

[Apache 2.0](LICENSE)
