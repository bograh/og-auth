import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { existsSync, mkdirSync, openSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { totp } from "./totp";

const here = dirname(fileURLToPath(import.meta.url));
const binary = resolve(here, "../../bin/og-auth");
export const stateFile = resolve(here, ".state.json");

export const operator = { email: "root@example.com", password: "operator-passphrase-1" };
const bootstrap = { email: "bootstrap@example.com", password: "bootstrap-passphrase-1" };
const exampleRoot = resolve(here, "../../examples/go-react");
const nextRoot = resolve(here, "../../examples/nextjs");

/** Signs a second operator in over the API and turns on MFA, so setup can use the Admin API. */
async function adminToken(base: string, appId: string): Promise<string> {
  const post = async (path: string, body: unknown, token?: string) => {
    const res = await fetch(base + path, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: JSON.stringify(body),
    });
    if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
    return (await res.json()) as Record<string, string>;
  };
  const signIn = await post("/v1/signin/password", { app_id: appId, email: bootstrap.email, password: bootstrap.password });
  const enroll = await post("/v1/me/mfa/totp", {}, signIn["access_token"]);
  await post(`/v1/me/mfa/totp/${enroll["factor_id"]}/confirm`, { code: totp(enroll["secret"] as string) }, signIn["access_token"]);
  return signIn["access_token"] as string;
}

function docker(...args: string[]): string {
  return execFileSync("docker", args, { encoding: "utf8" }).trim();
}

function hostPort(container: string, port: string): string {
  // "0.0.0.0:49153" (possibly several lines for IPv4/IPv6)
  return docker("port", container, port).split("\n")[0]!.split(":").pop()!;
}

function freePort(): Promise<number> {
  return new Promise((ok, fail) => {
    const srv = createServer();
    srv.once("error", fail);
    srv.listen(0, "127.0.0.1", () => {
      const { port } = srv.address() as { port: number };
      srv.close(() => ok(port));
    });
  });
}

async function waitFor(what: string, check: () => Promise<boolean> | boolean, seconds = 60): Promise<void> {
  const deadline = Date.now() + seconds * 1000;
  while (Date.now() < deadline) {
    try {
      if (await check()) return;
    } catch {
      // not ready yet
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`timed out waiting for ${what}`);
}

export default async function globalSetup(): Promise<() => Promise<void>> {
  if (!existsSync(binary)) throw new Error(`${binary} not found: run \`make build\` first`);
  const suffix = Date.now().toString(36);
  const pg = `ogauth-e2e-pg-${suffix}`;
  const redis = `ogauth-e2e-redis-${suffix}`;
  docker("run", "-d", "--rm", "--name", pg, "-P", "-e", "POSTGRES_USER=ogauth", "-e", "POSTGRES_PASSWORD=ogauth", "-e", "POSTGRES_DB=ogauth", "postgres:17-alpine");
  docker("run", "-d", "--rm", "--name", redis, "-P", "redis:7-alpine");
  const stopContainers = () => {
    for (const c of [pg, redis]) {
      try {
        docker("rm", "-f", c);
      } catch {
        // already gone
      }
    }
  };

  try {
    // The image starts a temporary server for initialisation, stops it and
    // starts the real one: wait for the second "ready" line.
    await waitFor("postgres", () => {
      const out = spawnSync("docker", ["logs", pg], { encoding: "utf8" }); // postgres logs to stderr
      const all = out.stdout + out.stderr;
      return (all.match(/database system is ready to accept connections/g) ?? []).length >= 2;
    });
    const port = await freePort();
    // "localhost", not 127.0.0.1: WebAuthn refuses IP addresses as relying
    // party IDs, and passkeys are tested here (servers still bind 127.0.0.1).
    const base = `http://localhost:${port}`;
    const env = {
      ...process.env,
      OGAUTH_ENV: "development",
      OGAUTH_MASTER_KEY: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
      OGAUTH_SERVER_ADDR: `127.0.0.1:${port}`,
      OGAUTH_SERVER_PUBLIC_URL: base,
      OGAUTH_DATABASE_URL: `postgres://ogauth:ogauth@127.0.0.1:${hostPort(pg, "5432/tcp")}/ogauth?sslmode=disable`,
      OGAUTH_REDIS_URL: `redis://127.0.0.1:${hostPort(redis, "6379/tcp")}/0`,
      OGAUTH_SECURITY_BREACH_CHECK: "off",
      OGAUTH_SERVER_METRICS_ADDR: "127.0.0.1:0",
      OGAUTH_SECURITY_ARGON2_MEMORY_KIB: "1024",
      OGAUTH_SECURITY_ARGON2_ITERATIONS: "1",
      OGAUTH_SECURITY_ARGON2_PARALLELISM: "1",
      OGAUTH_ADMIN_PASSWORD: operator.password,
    };
    // Server logs go to a file next to the test results, for debugging failures.
    mkdirSync(resolve(here, "../test-results"), { recursive: true });
    const serverLog = openSync(resolve(here, "../test-results/og-auth.log"), "w");
    const server = spawn(binary, ["serve"], { env, stdio: ["ignore", serverLog, serverLog] });
    await waitFor("og-auth", async () => (await fetch(`${base}/readyz`)).ok);
    execFileSync(binary, ["admin", "create", "-email", operator.email], { env, stdio: "ignore" });
    execFileSync(binary, ["admin", "create", "-email", bootstrap.email], { env: { ...env, OGAUTH_ADMIN_PASSWORD: bootstrap.password }, stdio: "ignore" });

    // --- the example app: Og-Auth app + API key, the Go API, the React app ---
    const admin = await adminToken(base, "00000000-0000-7000-8000-00000000da5b");
    const adminPost = async (path: string, body: unknown) => {
      const res = await fetch(`${base}/v1/admin${path}`, {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: `Bearer ${admin}` },
        body: JSON.stringify(body),
      });
      if (!res.ok) throw new Error(`${path}: ${res.status} ${await res.text()}`);
      return (await res.json()) as Record<string, unknown>;
    };
    const [apiPort, webPort] = [await freePort(), await freePort()];
    const web = `http://localhost:${webPort}`;
    const app = await adminPost("/apps", { name: "Acme Shop", type: "spa", allowed_origins: [web], app_url: `${web}/` });
    const key = await adminPost("/api-keys", { name: "example-api", scopes: ["revocations:read", "users:write", "sessions:write", "apps:write"] });

    const exampleApi = spawn("go", ["run", "."], {
      cwd: resolve(exampleRoot, "api"),
      env: { ...process.env, OGAUTH_ISSUER: base, OGAUTH_APP_ID: String(app["id"]), OGAUTH_API_KEY: String(key["key"]), ADDR: `127.0.0.1:${apiPort}`, WEB_ORIGIN: web },
      stdio: "ignore",
      detached: true,
    });
    const exampleWeb = spawn("pnpm", ["exec", "vite", "--host", "127.0.0.1", "--port", String(webPort), "--strictPort"], {
      cwd: resolve(exampleRoot, "web"),
      env: { ...process.env, VITE_OGAUTH_ISSUER: base, VITE_OGAUTH_APP_ID: String(app["id"]), VITE_API_URL: `http://localhost:${apiPort}` },
      stdio: "ignore",
      detached: true,
    });
    await waitFor("example API", async () => (await fetch(`http://127.0.0.1:${apiPort}/healthz`)).status === 204, 120);
    await waitFor("example web app", async () => (await fetch(web)).ok, 60);

    // --- the Next.js example (built beforehand: pnpm --filter @og-auth/example-nextjs build) ---
    if (!existsSync(resolve(nextRoot, ".next/BUILD_ID"))) throw new Error("examples/nextjs is not built: run `pnpm --filter @og-auth/example-nextjs build`");
    const nextPort = await freePort();
    const nextWeb = `http://localhost:${nextPort}`;
    const nextApp = await adminPost("/apps", { name: "Acme Notes", type: "spa", allowed_origins: [nextWeb], app_url: `${nextWeb}/` });
    const exampleNext = spawn("pnpm", ["exec", "next", "start", "-H", "127.0.0.1", "-p", String(nextPort)], {
      cwd: nextRoot,
      env: { ...process.env, OGAUTH_ISSUER: base, OGAUTH_APP_ID: String(nextApp["id"]), NEXT_TELEMETRY_DISABLED: "1" },
      stdio: "ignore",
      detached: true,
    });
    await waitFor("Next.js example", async () => (await fetch(nextWeb)).ok, 60);

    mkdirSync(here, { recursive: true });
    writeFileSync(stateFile, JSON.stringify({ base, web, exampleApi: `http://localhost:${apiPort}`, appId: app["id"], apiKey: key["key"], nextWeb }));
    const killGroup = (p: ChildProcess) => {
      try {
        if (p.pid) process.kill(-p.pid, "SIGTERM"); // the whole group: go run's child, vite's workers
      } catch {
        // already exited
      }
    };
    return async () => {
      killGroup(exampleApi);
      killGroup(exampleWeb);
      killGroup(exampleNext);
      server.kill("SIGTERM");
      stopContainers();
    };
  } catch (err) {
    stopContainers();
    throw err;
  }
}
