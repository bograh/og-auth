// Helpers to pass WebAuthn options and results between Og-Auth (JSON with
// base64url binary fields) and the browser (ArrayBuffers) (SDK-JS-4).

function fromB64url(s: string): ArrayBuffer {
  const b64 = s.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(b64 + "===".slice((b64.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out.buffer;
}

function toB64url(buf: ArrayBuffer | ArrayBufferView): string {
  const bytes = buf instanceof ArrayBuffer ? new Uint8Array(buf) : new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

type Json = Record<string, unknown>;

function decodeDescriptors(list: unknown): PublicKeyCredentialDescriptor[] | undefined {
  if (!Array.isArray(list)) return undefined;
  return list.map((d: Json) => ({ ...(d as object), id: fromB64url(d["id"] as string) }) as PublicKeyCredentialDescriptor);
}

export function creationOptions(o: Json): PublicKeyCredentialCreationOptions {
  const user = o["user"] as Json;
  const excludeCredentials = decodeDescriptors(o["excludeCredentials"]);
  return {
    ...(o as object),
    challenge: fromB64url(o["challenge"] as string),
    user: { ...(user as object), id: fromB64url(user["id"] as string) } as PublicKeyCredentialUserEntity,
    ...(excludeCredentials ? { excludeCredentials } : {}),
  } as PublicKeyCredentialCreationOptions;
}

export function requestOptions(o: Json): PublicKeyCredentialRequestOptions {
  const allowCredentials = decodeDescriptors(o["allowCredentials"]);
  return {
    ...(o as object),
    challenge: fromB64url(o["challenge"] as string),
    ...(allowCredentials ? { allowCredentials } : {}),
  } as PublicKeyCredentialRequestOptions;
}

/** Serialises a PublicKeyCredential the way Og-Auth expects. */
export function credentialJSON(cred: PublicKeyCredential): Json {
  const r = cred.response as AuthenticatorAttestationResponse & AuthenticatorAssertionResponse;
  const response: Json = { clientDataJSON: toB64url(r.clientDataJSON) };
  if ("attestationObject" in r && r.attestationObject) {
    response["attestationObject"] = toB64url(r.attestationObject);
    if (typeof r.getTransports === "function") response["transports"] = r.getTransports();
  }
  if ("authenticatorData" in r && r.authenticatorData) {
    response["authenticatorData"] = toB64url(r.authenticatorData);
    response["signature"] = toB64url(r.signature);
    if (r.userHandle) response["userHandle"] = toB64url(r.userHandle);
  }
  return {
    id: cred.id,
    rawId: toB64url(cred.rawId),
    type: cred.type,
    response,
    clientExtensionResults: cred.getClientExtensionResults(),
    authenticatorAttachment: cred.authenticatorAttachment ?? undefined,
  };
}

/** Whether this browser can use passkeys at all. */
export function passkeysSupported(): boolean {
  return typeof window !== "undefined" && typeof window.PublicKeyCredential === "function" && typeof navigator.credentials?.create === "function";
}
