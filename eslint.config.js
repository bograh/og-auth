import js from "@eslint/js";
import reactHooks from "eslint-plugin-react-hooks";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  {
    ignores: ["**/dist/**", "**/dist-sandbox/**", "**/.next/**", "**/next-env.d.ts", "**/node_modules/**", "**/generated/**", "**/test-results/**", "server/**", "sdks/go/**", "sdks/python/**", "website/**"],
  },
  js.configs.recommended,
  tseslint.configs.strict,
  {
    languageOptions: {
      globals: { ...globals.browser, ...globals.node },
    },
  },
  {
    files: ["dashboard/**/*.{ts,tsx}", "sdks/react/**/*.{ts,tsx}", "examples/nextjs/**/*.{ts,tsx}"],
    plugins: { "react-hooks": reactHooks },
    rules: reactHooks.configs.recommended.rules,
  },
  {
    // Tests index into arrays they just asserted on, and capture values
    // from probe components during render.
    files: ["**/*.test.{ts,tsx}", "**/e2e/**/*.ts"],
    rules: { "@typescript-eslint/no-non-null-assertion": "off", "react-hooks/globals": "off" },
  },
  {
    // k6 load test scripts: k6's own runtime globals.
    files: ["load/**/*.js"],
    languageOptions: { globals: { __ENV: "readonly", __VU: "readonly", __ITER: "readonly" } },
  },
);
