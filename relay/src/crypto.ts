// Mirrors core/src/account.rs. Byte layouts must stay identical.

import { b64decode, HttpError } from "./util";

export interface DeviceCertificate {
  user_id: string;
  device_id: string;
  device_signature_key: string; // base64
  account_public_key: string; // base64
  issued_at: number;
  signature: string; // base64
}

const enc = new TextEncoder();

function u32be(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n);
  return b;
}

function u64be(n: number): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}

function concat(parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}

function lp(b: Uint8Array): Uint8Array[] {
  return [u32be(b.length), b];
}

export function certMessage(c: DeviceCertificate): Uint8Array {
  return concat([
    enc.encode("chain-device-certificate-v1"),
    ...lp(enc.encode(c.user_id)),
    ...lp(enc.encode(c.device_id)),
    ...lp(b64decode(c.device_signature_key)),
    ...lp(b64decode(c.account_public_key)),
    u64be(c.issued_at),
  ]);
}

export function registrationMessage(userId: string, deviceId: string, nonce: Uint8Array): Uint8Array {
  return concat([
    enc.encode("chain-device-registration-v1"),
    ...lp(enc.encode(userId)),
    ...lp(enc.encode(deviceId)),
    nonce,
  ]);
}

export async function verifyEd25519(
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  try {
    const key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
    return await crypto.subtle.verify({ name: "Ed25519" }, key, signature, message);
  } catch {
    return false;
  }
}

export function parseCert(v: unknown): DeviceCertificate {
  const c = v as DeviceCertificate;
  if (
    !c ||
    typeof c.user_id !== "string" ||
    typeof c.device_id !== "string" ||
    typeof c.device_signature_key !== "string" ||
    typeof c.account_public_key !== "string" ||
    typeof c.signature !== "string" ||
    !Number.isSafeInteger(c.issued_at)
  ) {
    throw new HttpError(400, "invalid certificate");
  }
  return {
    user_id: c.user_id,
    device_id: c.device_id,
    device_signature_key: c.device_signature_key,
    account_public_key: c.account_public_key,
    issued_at: c.issued_at,
    signature: c.signature,
  };
}

export async function verifyCert(c: DeviceCertificate): Promise<void> {
  const ok = await verifyEd25519(b64decode(c.account_public_key), certMessage(c), b64decode(c.signature));
  if (!ok) throw new HttpError(400, "certificate signature invalid");
}
