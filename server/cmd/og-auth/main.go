// Command og-auth is the Og-Auth server and its operational CLI.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/og-auth/og-auth/server/internal/app"
	"github.com/og-auth/og-auth/server/internal/config"
	"github.com/og-auth/og-auth/server/internal/db"
	"github.com/og-auth/og-auth/server/internal/logging"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

const usage = `og-auth — self-hostable authentication server

Usage:
  og-auth <command> [flags]

Commands:
  serve             Run the API server
  migrate up        Apply pending database migrations
  migrate status    Show the current and latest schema versions
  migrate down      Roll back the most recent migration (development only)
  keys rotate       Rotate the token signing key
  healthcheck       Exit 0 if the local server is ready (for container healthchecks)
  version           Print the version

Flags:
  -config <path>    YAML config file (default: $OGAUTH_CONFIG; optional)

Every setting can also be given as an OGAUTH_* environment variable, e.g.
OGAUTH_DATABASE_URL for database.url. Environment variables win over the file.
`

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]

	switch cmd {
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, version)
		return 0
	case "help", "-h", "-help", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	case "healthcheck":
		if err := healthcheck(ctx, rest); err != nil {
			fmt.Fprintf(stderr, "og-auth: unhealthy: %v\n", err)
			return 1
		}
		return 0
	}

	// Sub-actions ("migrate up") come before flags.
	var action string
	if (cmd == "migrate" || cmd == "keys") && len(rest) > 0 && rest[0] != "" && rest[0][0] != '-' {
		action, rest = rest[0], rest[1:]
	}

	fs := flag.NewFlagSet("og-auth "+cmd, flag.ContinueOnError)
	fs.SetOutput(stderr)
	configPath := fs.String("config", os.Getenv("OGAUTH_CONFIG"), "path to YAML config file")
	if err := fs.Parse(rest); err != nil {
		return 2
	}

	var err error
	switch {
	case cmd == "serve":
		err = serve(ctx, *configPath, stderr)
	case cmd == "migrate" && (action == "up" || action == "status" || action == "down"):
		err = migrate(ctx, *configPath, action, stdout, stderr)
	case cmd == "keys" && action == "rotate":
		err = rotateKeys(ctx, *configPath, stdout, stderr)
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", cmd+" "+action, usage)
		return 2
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "og-auth: %v\n", err)
		return 1
	}
	return 0
}

// healthcheck probes /readyz on the local listener. It exists because the
// distroless image has no shell or curl for a container HEALTHCHECK.
func healthcheck(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("og-auth healthcheck", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	addr := os.Getenv("OGAUTH_SERVER_ADDR")
	if addr == "" {
		addr = config.Default().Server.Addr
	}
	fs.StringVar(&addr, "addr", addr, "server listen address")
	if err := fs.Parse(args); err != nil {
		return err
	}
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid address %q", addr)
	}

	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort("127.0.0.1", port)+"/readyz", nil) //nolint:gosec // host is fixed to loopback; only the port is operator-supplied
	if err != nil {
		return err
	}
	res, err := http.DefaultClient.Do(req) //nolint:gosec // loopback-only request built above
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return fmt.Errorf("readyz returned %d", res.StatusCode)
	}
	return nil
}

func setup(configPath string, stderr io.Writer) (*config.Config, *slog.Logger, error) {
	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, nil, err
	}
	return cfg, logging.New(stderr, cfg.Log.Level, cfg.Log.Format), nil
}

func serve(ctx context.Context, configPath string, stderr io.Writer) error {
	cfg, logger, err := setup(configPath, stderr)
	if err != nil {
		return err
	}
	logger.Info("starting og-auth", slog.String("version", version))
	a, err := app.New(ctx, cfg, logger, app.Options{})
	if err != nil {
		return err
	}
	defer a.Close()
	return a.Serve(ctx)
}

func migrate(ctx context.Context, configPath, action string, stdout, stderr io.Writer) error {
	cfg, logger, err := setup(configPath, stderr)
	if err != nil {
		return err
	}
	a, err := app.New(ctx, cfg, logger, app.Options{SkipBootstrap: true})
	if err != nil {
		return err
	}
	defer a.Close()

	switch action {
	case "up":
		applied, err := app.Migrate(ctx, a.Pool())
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "applied %d migration(s)\n", applied)
	case "down":
		if cfg.IsProduction() {
			return errors.New("migrate down is disabled when env is production")
		}
		if err := db.MigrateDown(ctx, a.Pool()); err != nil {
			return err
		}
		fmt.Fprintln(stdout, "rolled back 1 migration")
	case "status":
		current, target, err := db.Version(ctx, a.Pool())
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "current version: %d\nlatest version:  %d\npending:         %d\n", current, target, target-current)
	}
	return nil
}

func rotateKeys(ctx context.Context, configPath string, stdout, stderr io.Writer) error {
	cfg, logger, err := setup(configPath, stderr)
	if err != nil {
		return err
	}
	a, err := app.New(ctx, cfg, logger, app.Options{SkipBootstrap: true})
	if err != nil {
		return err
	}
	defer a.Close()

	kid, err := a.Keys().Rotate(ctx)
	if err != nil {
		return err
	}
	// The kid is a public identifier (it is published in the JWKS).
	fmt.Fprintf(stdout, "signing key rotated; active kid: %s\n", kid)
	return nil
}
