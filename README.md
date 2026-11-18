# Og-Auth

Self-hostable, developer-first authentication and user management: a single Go
binary backed by PostgreSQL and Redis, with first-party Go, TypeScript and React
SDKs and a React admin dashboard. Sessions are first-class — every session is
visible, attributable to a device, and revocable within seconds.

> **Status:** v1.0 release candidate (Phase 2). Awaiting an external penetration test before general availability; see [docs/gaps.md](docs/gaps.md).

See [PRD.md](PRD.md) for the full product requirements.

## Repository layout

| Path | Contents |
|---|---|
| `api/` | `openapi.yaml` — the API contract and source of truth for server stubs and SDK clients |
| `server/` | Go server (`og-auth` binary): API, migrations, key management |
| `sdks/go/` | Go SDK (`github.com/og-auth/og-auth-go`) |
| `sdks/js/` | Framework-agnostic browser SDK (`@og-auth/js`) |
| `sdks/react/` | React SDK (`@og-auth/react`) |
| `sdks/node/` | Node.js and edge SDK (`@og-auth/node`) |
| `sdks/nextjs/` | Next.js App Router support (`@og-auth/nextjs`) |
| `sdks/python/` | Python SDK (`og-auth`): FastAPI and Django |
| `dashboard/` | React admin dashboard |
| `examples/` | Demo apps for every SDK: React, Node.js, Python, Go and Next.js ([examples/README.md](examples/README.md)) |
| `e2e/` | Black-box product test: the real binary, SMTP and the Go SDK |
| `deploy/` | Helm chart |
| `docs/` | Documentation |

## Quick start

```sh
cp .env.example .env
echo "OGAUTH_MASTER_KEY=$(openssl rand -base64 32)" >> .env
docker compose up --build -d
docker compose exec og-auth /og-auth admin create -email you@example.com
```

Then open the dashboard at <http://localhost:8080/dashboard/>. Emails land
in Mailpit at <http://localhost:8025>. [docs/quickstart.md](docs/quickstart.md)
continues from there to a protected Go API and a React sign-in page.

## Development

Requirements: Go 1.26+, Node 22+, pnpm, Docker (for integration tests).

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
