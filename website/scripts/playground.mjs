// Builds the Acme Tasks sandbox (examples/react-tasks in sandbox mode) and
// copies it to static/playground/, served at /playground/. The sandbox
// lives in the SDK workspace, so the repository root must be installed
// first (pnpm install at the root).
import { execFileSync } from "node:child_process";
import { cpSync, existsSync, rmSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const site = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const root = resolve(site, "..");
const built = resolve(root, "examples/react-tasks/dist-sandbox");
const target = resolve(site, "static/playground");

if (!existsSync(resolve(root, "node_modules"))) {
  console.error("playground: run `pnpm install` at the repository root first; the sandbox is built from the SDK workspace.");
  process.exit(1);
}
execFileSync("pnpm", ["--filter", "@og-auth/example-react-tasks", "build:sandbox"], { cwd: root, stdio: "inherit" });
rmSync(target, { recursive: true, force: true });
cpSync(built, target, { recursive: true });
console.log(`playground: copied the sandbox to ${target}`);
