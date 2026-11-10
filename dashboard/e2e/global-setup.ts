import { execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:net";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const binary = resolve(here, "../../bin/og-auth");
export const stateFile = resolve(here, ".state.json");

export const operator = { email: "root@example.com", password: "operator-passphrase-1" };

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
    const base = `http://127.0.0.1:${port}`;
    const env = {
      ...process.env,
      OGAUTH_ENV: "development",
      OGAUTH_MASTER_KEY: "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=",
      OGAUTH_SERVER_ADDR: `127.0.0.1:${port}`,
      OGAUTH_SERVER_PUBLIC_URL: base,
      OGAUTH_DATABASE_URL: `postgres://ogauth:ogauth@127.0.0.1:${hostPort(pg, "5432/tcp")}/ogauth?sslmode=disable`,
      OGAUTH_REDIS_URL: `redis://127.0.0.1:${hostPort(redis, "6379/tcp")}/0`,
      OGAUTH_SECURITY_BREACH_CHECK: "off",
      OGAUTH_SECURITY_ARGON2_MEMORY_KIB: "1024",
      OGAUTH_SECURITY_ARGON2_ITERATIONS: "1",
      OGAUTH_SECURITY_ARGON2_PARALLELISM: "1",
      OGAUTH_ADMIN_PASSWORD: operator.password,
    };
    const server = spawn(binary, ["serve"], { env, stdio: ["ignore", "ignore", "inherit"] });
    await waitFor("og-auth", async () => (await fetch(`${base}/readyz`)).ok);
    execFileSync(binary, ["admin", "create", "-email", operator.email], { env, stdio: "ignore" });

    mkdirSync(here, { recursive: true });
    writeFileSync(stateFile, JSON.stringify({ base }));
    return async () => {
      server.kill("SIGTERM");
      stopContainers();
    };
  } catch (err) {
    stopContainers();
    throw err;
  }
}
