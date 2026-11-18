/**
 * Small Web Crypto helpers for the simulated Og-Auth: JWT signing, HMAC,
 * TOTP (RFC 6238) and the encodings they need. Nothing here leaves the page.
 */

const enc = new TextEncoder();

export function b64url(bytes: Uint8Array): string {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(s: string): Uint8Array<ArrayBuffer> {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function b64urlJSON(value: unknown): string {
  return b64url(enc.encode(JSON.stringify(value)));
}

export function randomBytes(n: number): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(n));
}

/** A random URL-safe string, for opaque tokens. */
export function randomToken(bytes = 24): string {
  return b64url(randomBytes(bytes));
}

export function hex(buf: ArrayBuffer): string {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** RFC 4648 base32 without padding, as authenticator apps expect. */
export function base32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const b of bytes) {
    value = (value << 8) | b;
    bits += 8;
    while (bits >= 5) {
      out += B32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += B32[(value << (5 - bits)) & 31];
  return out;
}

export const TOTP_PERIOD = 30;

/** The RFC 6238 code (SHA-1, 6 digits) for a 30-second step. */
export async function totpCode(secret: Uint8Array<ArrayBuffer>, step: number): Promise<string> {
  const key = await crypto.subtle.importKey("raw", secret, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new DataView(new ArrayBuffer(8));
  msg.setUint32(0, Math.floor(step / 2 ** 32));
  msg.setUint32(4, step >>> 0);
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg.buffer));
  const off = (mac[19] ?? 0) & 0xf;
  const bin = (((mac[off] ?? 0) & 0x7f) << 24) | ((mac[off + 1] ?? 0) << 16) | ((mac[off + 2] ?? 0) << 8) | (mac[off + 3] ?? 0);
  return String(bin % 1_000_000).padStart(6, "0");
}

export function currentStep(now = Date.now()): number {
  return Math.floor(now / 1000 / TOTP_PERIOD);
}

/** Hex HMAC-SHA256, as Og-Auth signs webhooks. */
export async function hmacHex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode(message)));
}

/** The token signing key. Ed25519 where the browser has it, else P-256. */
export interface SigningKey {
  alg: "EdDSA" | "ES256";
  kid: string;
  /** Non-extractable: the page can sign with it but never read it. */
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  /** The public half, as published in the JWKS. */
  jwk: Record<string, string>;
}

export async function generateSigningKey(): Promise<SigningKey> {
  const kid = `sbx_${b64url(randomBytes(9))}`;
  try {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
    const pub = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return { alg: "EdDSA", kid, privateKey: pair.privateKey, publicKey: pair.publicKey, jwk: { kty: "OKP", crv: "Ed25519", x: pub.x ?? "", kid, alg: "EdDSA", use: "sig" } };
  } catch {
    // Browsers without Ed25519 in Web Crypto: Og-Auth also signs with ES256.
    const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
    const pub = await crypto.subtle.exportKey("jwk", pair.publicKey);
    return {
      alg: "ES256",
      kid,
      privateKey: pair.privateKey,
      publicKey: pair.publicKey,
      jwk: { kty: "EC", crv: "P-256", x: pub.x ?? "", y: pub.y ?? "", kid, alg: "ES256", use: "sig" },
    };
  }
}

function algParams(alg: SigningKey["alg"]): AlgorithmIdentifier | EcdsaParams {
  return alg === "EdDSA" ? { name: "Ed25519" } : { name: "ECDSA", hash: "SHA-256" };
}

/** Signs an access token: a JWS with `typ: at+jwt`, like Og-Auth's. */
export async function signJwt(key: SigningKey, claims: Record<string, unknown>): Promise<string> {
  const head = b64urlJSON({ alg: key.alg, kid: key.kid, typ: "at+jwt" });
  const body = b64urlJSON(claims);
  const sig = await crypto.subtle.sign(algParams(key.alg), key.privateKey, enc.encode(`${head}.${body}`));
  return `${head}.${body}.${b64url(new Uint8Array(sig))}`;
}

/** Checks a token this server signed and returns its claims, or null. */
export async function verifyOwnJwt(key: SigningKey, token: string): Promise<Record<string, unknown> | null> {
  const [h, p, s] = token.split(".");
  if (!h || !p || !s) return null;
  try {
    const header = JSON.parse(new TextDecoder().decode(b64urlDecode(h))) as { kid?: string; typ?: string };
    if (header.kid !== key.kid || header.typ !== "at+jwt") return null;
    const ok = await crypto.subtle.verify(algParams(key.alg), key.publicKey, b64urlDecode(s), enc.encode(`${h}.${p}`));
    if (!ok) return null;
    return JSON.parse(new TextDecoder().decode(b64urlDecode(p))) as Record<string, unknown>;
  } catch {
    return null;
  }
}

/** Decodes a JWT's header and claims without verifying it, for the inspector. */
export function decodeJwt(token: string): { header: Record<string, unknown>; claims: Record<string, unknown> } | null {
  const [h, p, s] = token.split(".");
  if (!h || !p || s === undefined) return null;
  try {
    const dec = new TextDecoder();
    return {
      header: JSON.parse(dec.decode(b64urlDecode(h))) as Record<string, unknown>,
      claims: JSON.parse(dec.decode(b64urlDecode(p))) as Record<string, unknown>,
    };
  } catch {
    return null;
  }
}
