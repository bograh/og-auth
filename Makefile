# Og-Auth developer tasks. Run `make help` for a list.
.DEFAULT_GOAL := help
GOVULNCHECK := go run golang.org/x/vuln/cmd/govulncheck@v1.9.0

.PHONY: help
help: ## List available targets
	@grep -hE '^[a-zA-Z_-]+:.*## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*## "}; {printf "  %-14s %s\n", $$1, $$2}'

.PHONY: generate
generate: ## Regenerate code from api/openapi.yaml and SQL queries
	cd server && go generate ./... && sqlc generate
	pnpm generate

.PHONY: check-generated
check-generated: generate ## Fail if generated code is out of date
	git diff --exit-code -- server/internal/api server/internal/db/dbgen sdks/js/src/generated

.PHONY: lint
lint: ## Lint Go, TypeScript and the OpenAPI spec
	cd server && golangci-lint run ./...
	cd sdks/go && go vet ./...
	cd e2e && go vet ./...
	cd examples/go-react/api && go vet ./...
	pnpm lint
	pnpm typecheck
	pnpm lint:api

.PHONY: test
test: ## Run all tests (integration tests need Docker)
	cd server && go test -race ./...
	cd sdks/go && for m in . gin echo fiber grpc; do (cd $$m && go test -race ./...) || exit 1; done
	cd e2e && go test ./...
	pnpm test

.PHONY: test-short
test-short: ## Run unit tests only (no Docker)
	cd server && go test -short ./...
	cd sdks/go && go test -short ./...

.PHONY: vuln
vuln: ## Scan dependencies for known vulnerabilities
	cd server && $(GOVULNCHECK) ./...
	cd sdks/go && for m in . gin echo fiber grpc; do (cd $$m && $(GOVULNCHECK) ./...) || exit 1; done
	pnpm audit --audit-level=moderate

.PHONY: dashboard
dashboard: ## Build the admin dashboard and stage it for embedding
	pnpm --filter @og-auth/dashboard build
	find server/internal/dashboardui/dist -mindepth 1 ! -name .gitkeep -delete
	cp -R dashboard/dist/. server/internal/dashboardui/dist/
	pnpm --filter @og-auth/hosted build
	find server/internal/dashboardui/hosted -mindepth 1 ! -name .gitkeep -delete
	cp -R hosted/dist/. server/internal/dashboardui/hosted/

.PHONY: docs
docs: ## Build the documentation site into website/build (its own pnpm project; the sandbox comes from the root workspace)
	pnpm install --frozen-lockfile
	cd website && pnpm install --frozen-lockfile && pnpm run build

.PHONY: build
build: dashboard ## Build the server binary, dashboard included, into ./bin
	cd server && CGO_ENABLED=0 go build -trimpath -o ../bin/og-auth ./cmd/og-auth

.PHONY: up
up: ## Start the local stack (needs .env; see .env.example)
	docker compose up --build -d

.PHONY: down
down: ## Stop the local stack
	docker compose down
