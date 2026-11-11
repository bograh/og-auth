import type { NextConfig } from "next";

const config: NextConfig = {
  // The SDK packages ship TypeScript source inside this workspace.
  transpilePackages: ["@og-auth/nextjs", "@og-auth/react", "@og-auth/js", "@og-auth/node"],
};

export default config;
