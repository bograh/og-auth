// Node strips TypeScript types on its own (22.18+), but it doesn't guess
// file extensions. @og-auth/node is a workspace package whose source uses
// extensionless imports (`./verifier`), as bundlers allow, so this hook
// retries a relative import from a .ts file with ".ts" added. A published
// @og-auth/node ships compiled JavaScript and needs none of this.
import { registerHooks } from "node:module";

registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (err) {
      const relative = specifier.startsWith("./") || specifier.startsWith("../");
      if (err?.code === "ERR_MODULE_NOT_FOUND" && relative && context.parentURL?.endsWith(".ts")) {
        return nextResolve(`${specifier}.ts`, context);
      }
      throw err;
    }
  },
});
