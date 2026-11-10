// Minimal typing for next/headers, so this package does not need Next.js
// installed to build. The real module is supplied by the app.
declare module "next/headers" {
  export function cookies(): Promise<{ get(name: string): { value: string } | undefined }>;
  export function headers(): Promise<{ get(name: string): string | null }>;
}
