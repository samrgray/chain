// APNs with token (JWT) auth. The payload carries only ciphertext: the
// iPhone’s Notification Service Extension decrypts it before anything shows.

import type { Env } from "./env";
import { b64decode } from "./util";

let cached: { jwt: string; exp: number; kid: string } | null = null;

function b64url(bytes: Uint8Array | string): string {
  const u = typeof bytes === "string" ? new TextEncoder().encode(bytes) : bytes;
  let s = "";
  for (const b of u) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function apnsJwt(env: Env): Promise<string | null> {
  if (!env.APNS_KEY_ID || !env.APNS_TEAM_ID || !env.APNS_PRIVATE_KEY) return null;
  const t = Math.floor(Date.now() / 1000);
  if (cached && cached.kid === env.APNS_KEY_ID && cached.exp > t) return cached.jwt;
  const pem = env.APNS_PRIVATE_KEY.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
  const key = await crypto.subtle.importKey(
    "pkcs8",
    b64decode(pem),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const head = b64url(JSON.stringify({ alg: "ES256", kid: env.APNS_KEY_ID }));
  const body = b64url(JSON.stringify({ iss: env.APNS_TEAM_ID, iat: t }));
  const sig = new Uint8Array(
    await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, new TextEncoder().encode(`${head}.${body}`)),
  );
  const jwt = `${head}.${body}.${b64url(sig)}`;
  // Apple accepts tokens up to an hour old and rejects refreshing more often
  // than every 20 minutes.
  cached = { jwt, exp: t + 40 * 60, kid: env.APNS_KEY_ID };
  return jwt;
}

export interface PushTarget {
  device_id: string;
  platform: string;
  push_token: string;
}

export type PushOutcome = "sent" | "unregistered" | "failed" | "skipped";

/**
 * Sends one visible notification. `ciphertext` is included when it fits under
 * APNs’ 4 KB limit; otherwise the extension fetches it by sequence number.
 */
export async function sendPush(
  env: Env,
  target: PushTarget,
  conversationId: string,
  seq: number,
  ciphertext: string | null,
): Promise<PushOutcome> {
  if (target.platform !== "ios") return "skipped"; // Android (FCM) comes with the Android app.
  const jwt = await apnsJwt(env);
  if (!jwt) return "skipped";
  const payload: Record<string, unknown> = {
    aps: {
      alert: { title: "Chain", body: "New message" },
      sound: "default",
      "mutable-content": 1,
      "thread-id": conversationId,
    },
    c: conversationId,
    s: seq,
  };
  if (ciphertext && ciphertext.length < 3000) payload.d = ciphertext;
  try {
    const res = await fetch(`https://${env.APNS_HOST}/3/device/${target.push_token}`, {
      method: "POST",
      headers: {
        authorization: `bearer ${jwt}`,
        "apns-topic": env.APNS_TOPIC,
        "apns-push-type": "alert",
        "apns-priority": "10",
        "apns-collapse-id": `${conversationId}:${seq}`.slice(0, 64),
      },
      body: JSON.stringify(payload),
    });
    if (res.ok) return "sent";
    if (res.status === 410 || res.status === 400) {
      const reason = ((await res.json().catch(() => ({}))) as { reason?: string }).reason;
      if (res.status === 410 || reason === "BadDeviceToken" || reason === "Unregistered") return "unregistered";
      console.warn("apns rejected", res.status, reason);
    } else {
      console.warn("apns error", res.status, await res.text().catch(() => ""));
    }
    return "failed";
  } catch (e) {
    console.warn("apns fetch failed", String(e));
    return "failed";
  }
}
