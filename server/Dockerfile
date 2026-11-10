# syntax=docker/dockerfile:1

FROM golang:1.27-alpine AS build
WORKDIR /src
# The server builds standalone; the repo-level go.work is for local development.
ENV GOWORK=off CGO_ENABLED=0
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG VERSION=dev
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/og-auth ./cmd/og-auth

# Distroless: no shell, no package manager, runs as an unprivileged user.
FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/og-auth /og-auth
USER nonroot:nonroot
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=4s --start-period=20s --retries=3 CMD ["/og-auth", "healthcheck"]
ENTRYPOINT ["/og-auth"]
CMD ["serve"]
