# syntax=docker/dockerfile:1
# Build from the repository root:
#   docker build -f server/Dockerfile -t og-auth .

# --- admin dashboard and hosted sign-in pages --------------------------------
# Build stages run on the build machine's platform and cross-compile, so
# multi-arch images need no emulation.
FROM --platform=$BUILDPLATFORM node:26-alpine AS dashboard
WORKDIR /src
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml tsconfig.base.json ./
# Node 25+ no longer bundles corepack; install the pnpm that package.json pins.
RUN npm install -g --no-fund --no-audit "$(node -p 'require("./package.json").packageManager')"
COPY sdks/js/package.json sdks/js/
COPY sdks/react/package.json sdks/react/
COPY dashboard/package.json dashboard/
COPY hosted/package.json hosted/
RUN --mount=type=cache,target=/root/.local/share/pnpm/store pnpm install --frozen-lockfile
COPY sdks/js sdks/js
COPY sdks/react sdks/react
COPY dashboard dashboard
COPY hosted hosted
RUN pnpm --filter @og-auth/dashboard build && pnpm --filter @og-auth/hosted build

# --- server ------------------------------------------------------------------
FROM --platform=$BUILDPLATFORM golang:1.27-alpine AS build
ARG TARGETOS=linux TARGETARCH
WORKDIR /src
# The server builds standalone; the repo-level go.work is for local development.
ENV GOWORK=off CGO_ENABLED=0
COPY server/go.mod server/go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY server/ .
# Embed the dashboard and the hosted pages into the binary.
COPY --from=dashboard /src/dashboard/dist/ internal/dashboardui/dist/
COPY --from=dashboard /src/hosted/dist/ internal/dashboardui/hosted/
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/og-auth ./cmd/og-auth

# Distroless: no shell, no package manager, runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/og-auth /og-auth
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=4s --start-period=20s --retries=3 CMD ["/og-auth", "healthcheck"]
ENTRYPOINT ["/og-auth"]
CMD ["serve"]
