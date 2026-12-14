// Chain relay: stores and forwards ciphertext. See docs/ARCHITECTURE.md.

import { parseCert, registrationMessage, verifyCert, verifyEd25519, type DeviceCertificate } from "./crypto";
import type { Env } from "./env";
import { MAX_BLOB_BYTES } from "./objects";
import { sendPush } from "./push";
import {
  b64decode,
  b64encode,
  HttpError,
  json,
  now,
  randomBytes,
  readJson,
  requireId,
  requireString,
  sha256b64,
  timingSafeEqual,
  sha256,
} from "./util";

export { Conversation, Mailbox } from "./objects";

interface Device {
  id: string;
  user_id: string;
  is_admin: number;
}

type Handler = (req: Request, env: Env, ctx: ExecutionContext, params: string[], device: Device | null) => Promise<Response>;

const routes: Array<[string, RegExp, boolean, Handler]> = [];
function route(method: string, path: string, authed: boolean, h: Handler) {
  routes.push([method, new RegExp(`^${path}$`), authed, h]);
}

export default {
  async fetch(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    const url = new URL(req.url);
    try {
      for (const [method, re, authed, h] of routes) {
        const m = url.pathname.match(re);
        if (!m || req.method !== method) continue;
        const device = authed ? await authenticate(req, env) : null;
        return await h(req, env, ctx, m.slice(1), device);
      }
      return json({ error: "not found" }, 404);
    } catch (e) {
      if (e instanceof HttpError) return json({ error: e.message, ...e.extra }, e.status);
      console.error("unhandled", e instanceof Error ? e.stack : String(e));
      return json({ error: "internal error" }, 500);
    }
  },
} satisfies ExportedHandler<Env>;

async function authenticate(req: Request, env: Env): Promise<Device> {
  const h = req.headers.get("authorization") ?? "";
  const token = h.startsWith("Bearer ") ? h.slice(7) : "";
  if (!token) throw new HttpError(401, "missing token");
  const row = await env.DB.prepare(
    `SELECT d.id, d.user_id, u.is_admin FROM devices d JOIN users u ON u.id = d.user_id
     WHERE d.token_hash = ? AND d.revoked_at IS NULL`,
  )
    .bind(await sha256b64(token))
    .first<Device>();
  if (!row) throw new HttpError(401, "invalid token");
  return row;
}

// ---------- registration ----------

route("POST", "/v1/challenge", false, async (_req, env) => {
  const nonce = b64encode(randomBytes(32));
  await env.DB.batch([
    env.DB.prepare("DELETE FROM challenges WHERE expires_at < ?").bind(now()),
    env.DB.prepare("INSERT INTO challenges (nonce, expires_at) VALUES (?, ?)").bind(nonce, now() + 300),
  ]);
  return json({ nonce });
});

async function consumeChallenge(env: Env, nonce: unknown): Promise<Uint8Array> {
  if (typeof nonce !== "string") throw new HttpError(400, "missing nonce");
  const res = await env.DB.prepare("DELETE FROM challenges WHERE nonce = ? AND expires_at >= ?").bind(nonce, now()).run();
  if (!res.meta.changes) throw new HttpError(400, "challenge expired or already used");
  return b64decode(nonce);
}

/** Checks the certificate and that the caller holds the account key. */
async function verifyRegistration(
  cert: DeviceCertificate,
  nonceBytes: Uint8Array,
  signature: unknown,
  expectedAccountKey: string | null,
): Promise<void> {
  requireId(cert.user_id, "user_id");
  requireId(cert.device_id, "device_id");
  await verifyCert(cert);
  if (expectedAccountKey !== null && cert.account_public_key !== expectedAccountKey) {
    throw new HttpError(403, "certificate is not from this account’s key");
  }
  if (typeof signature !== "string") throw new HttpError(400, "missing registration signature");
  const ok = await verifyEd25519(
    b64decode(cert.account_public_key),
    registrationMessage(cert.user_id, cert.device_id, nonceBytes),
    b64decode(signature),
  );
  if (!ok) throw new HttpError(403, "registration signature invalid");
}

function requirePlatform(v: unknown): string {
  if (v !== "ios" && v !== "android" && v !== "desktop") throw new HttpError(400, "invalid platform");
  return v;
}

async function issueDevice(env: Env, cert: DeviceCertificate, platform: string): Promise<{ token: string; stmt: D1PreparedStatement }> {
  const token = b64encode(randomBytes(32)).replace(/=+$/, "");
  const stmt = env.DB.prepare(
    `INSERT INTO devices (id, user_id, cert, token_hash, platform, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
  ).bind(cert.device_id, cert.user_id, JSON.stringify(cert), await sha256b64(token), platform, now(), now());
  return { token, stmt };
}

route("POST", "/v1/signup", false, async (req, env) => {
  const body = await readJson(req);
  const cert = parseCert(body.cert);
  const displayName = requireString(body.display_name, "display_name", 60);
  const recoveryTokenHash = requireString(body.recovery_token_hash, "recovery_token_hash", 100);
  const sealedAccount = requireString(body.sealed_account, "sealed_account", 1000);
  const platform = requirePlatform(body.platform);
  const code = requireString(body.invite_code, "invite_code", 100);
  const nonce = await consumeChallenge(env, body.nonce);
  await verifyRegistration(cert, nonce, body.registration_signature, null);

  // The first person to sign up becomes the admin, whether they use the
  // optional BOOTSTRAP_INVITE secret or an invite inserted into the database.
  const anyUser = await env.DB.prepare("SELECT 1 FROM users LIMIT 1").first();
  const isAdmin = anyUser ? 0 : 1;
  const codeHash = await sha256b64(code);
  const stmts: D1PreparedStatement[] = [];
  if (!anyUser && env.BOOTSTRAP_INVITE && timingSafeEqual(await sha256(code), await sha256(env.BOOTSTRAP_INVITE))) {
    // Bootstrap code: no invite row needed.
  } else {
    const claimed = await env.DB.prepare(
      "UPDATE invites SET used_by = ?, used_at = ? WHERE code_hash = ? AND used_by IS NULL",
    )
      .bind(cert.user_id, now(), codeHash)
      .run();
    if (!claimed.meta.changes) throw new HttpError(403, "invite code is invalid or already used");
  }
  const existing = await env.DB.prepare("SELECT 1 FROM users WHERE id = ?").bind(cert.user_id).first();
  if (existing) throw new HttpError(409, "user already exists");

  const { token, stmt } = await issueDevice(env, cert, platform);
  stmts.push(
    env.DB.prepare(
      `INSERT INTO users (id, display_name, account_public_key, is_admin, recovery_token_hash, sealed_account, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    ).bind(cert.user_id, displayName, cert.account_public_key, isAdmin, recoveryTokenHash, sealedAccount, now()),
    stmt,
  );
  await env.DB.batch(stmts);
  return json({ device_token: token, is_admin: isAdmin === 1 });
});

route("POST", "/v1/devices/register", false, async (req, env, ctx) => {
  const body = await readJson(req);
  const cert = parseCert(body.cert);
  const platform = requirePlatform(body.platform);
  const nonce = await consumeChallenge(env, body.nonce);
  const user = await env.DB.prepare("SELECT account_public_key FROM users WHERE id = ?")
    .bind(requireId(cert.user_id, "user_id"))
    .first<{ account_public_key: string }>();
  if (!user) throw new HttpError(404, "no such user");
  await verifyRegistration(cert, nonce, body.registration_signature, user.account_public_key);
  const taken = await env.DB.prepare("SELECT 1 FROM devices WHERE id = ?").bind(cert.device_id).first();
  if (taken) throw new HttpError(409, "device id already registered");
  const { token, stmt } = await issueDevice(env, cert, platform);
  await stmt.run();
  ctx.waitUntil(broadcastDirectoryChange(env, cert.user_id));
  return json({ device_token: token });
});

route("POST", "/v1/recovery/fetch", false, async (req, env) => {
  const body = await readJson(req);
  const userId = requireId(body.user_id, "user_id");
  const token = b64decode(requireString(body.recovery_token, "recovery_token", 100));
  const user = await env.DB.prepare(
    "SELECT recovery_token_hash, sealed_account, recovery_failures, recovery_locked_until FROM users WHERE id = ?",
  )
    .bind(userId)
    .first<{ recovery_token_hash: string; sealed_account: string; recovery_failures: number; recovery_locked_until: number }>();
  // Same answer for unknown users and wrong tokens.
  if (!user) throw new HttpError(403, "recovery key not accepted");
  if (user.recovery_locked_until > now()) throw new HttpError(429, "too many attempts; try again later");
  const ok = timingSafeEqual(b64decode(user.recovery_token_hash), await sha256(token));
  if (!ok) {
    const failures = user.recovery_failures + 1;
    await env.DB.prepare("UPDATE users SET recovery_failures = ?, recovery_locked_until = ? WHERE id = ?")
      .bind(failures >= 5 ? 0 : failures, failures >= 5 ? now() + 900 : 0, userId)
      .run();
    throw new HttpError(403, "recovery key not accepted");
  }
  await env.DB.prepare("UPDATE users SET recovery_failures = 0 WHERE id = ?").bind(userId).run();
  const backups = await env.DB.prepare("SELECT label, data, updated_at FROM backups WHERE user_id = ? ORDER BY label")
    .bind(userId)
    .all();
  return json({ sealed_account: user.sealed_account, backups: backups.results });
});

// ---------- account ----------

route("GET", "/v1/me", true, async (_req, env, _ctx, _p, d) => {
  const user = await env.DB.prepare("SELECT id, display_name, is_admin FROM users WHERE id = ?").bind(d!.user_id).first();
  await env.DB.prepare("UPDATE devices SET last_seen_at = ? WHERE id = ?").bind(now(), d!.id).run();
  return json({ user, device_id: d!.id });
});

route("POST", "/v1/invites", true, async (_req, env, _ctx, _p, d) => {
  if (!d!.is_admin) throw new HttpError(403, "only admins can create invites");
  // 12 characters from an unambiguous alphabet, grouped for reading aloud.
  const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const raw = Array.from(randomBytes(12), (b) => alphabet[b % alphabet.length]).join("");
  const code = `${raw.slice(0, 4)}-${raw.slice(4, 8)}-${raw.slice(8)}`;
  await env.DB.prepare("INSERT INTO invites (code_hash, created_by, created_at) VALUES (?, ?, ?)")
    .bind(await sha256b64(code), d!.user_id, now())
    .run();
  return json({ code });
});

route("GET", "/v1/directory", true, async (_req, env) => {
  const users = await env.DB.prepare("SELECT id, display_name, account_public_key FROM users ORDER BY display_name").all<{
    id: string;
    display_name: string;
    account_public_key: string;
  }>();
  const devices = await env.DB.prepare(
    "SELECT id, user_id, cert, platform FROM devices WHERE revoked_at IS NULL ORDER BY created_at",
  ).all<{ id: string; user_id: string; cert: string; platform: string }>();
  return json({
    users: users.results.map((u) => ({
      ...u,
      devices: devices.results.filter((x) => x.user_id === u.id).map((x) => ({ ...JSON.parse(x.cert), platform: x.platform })),
    })),
  });
});

route("DELETE", "/v1/devices/([A-Za-z0-9_-]+)", true, async (_req, env, ctx, [id], d) => {
  const res = await env.DB.prepare("UPDATE devices SET revoked_at = ?, push_token = NULL WHERE id = ? AND user_id = ? AND revoked_at IS NULL")
    .bind(now(), id, d!.user_id)
    .run();
  if (!res.meta.changes) throw new HttpError(404, "no such device");
  await env.DB.prepare("DELETE FROM key_packages WHERE device_id = ?").bind(id).run();
  ctx.waitUntil(env.MAILBOX.get(env.MAILBOX.idFromName(id)).disconnect());
  ctx.waitUntil(broadcastDirectoryChange(env, d!.user_id));
  return json({ ok: true });
});

route("PUT", "/v1/push-token", true, async (req, env, _ctx, _p, d) => {
  const body = await readJson(req);
  const token = body.token === null ? null : requireString(body.token, "token", 300);
  await env.DB.prepare("UPDATE devices SET push_token = ? WHERE id = ?").bind(token, d!.id).run();
  return json({ ok: true });
});

// ---------- key packages ----------

route("POST", "/v1/keypackages", true, async (req, env, _ctx, _p, d) => {
  const body = await readJson<{ packages?: unknown }>(req);
  if (!Array.isArray(body.packages) || body.packages.length === 0 || body.packages.length > 100) {
    throw new HttpError(400, "packages must be 1–100 items");
  }
  const stmts = body.packages.map((p) => {
    b64decode(p as string);
    return env.DB.prepare("INSERT INTO key_packages (device_id, data, created_at) VALUES (?, ?, ?)").bind(d!.id, p, now());
  });
  await env.DB.batch(stmts);
  return json({ ok: true, count: await keyPackageCount(env, d!.id) });
});

async function keyPackageCount(env: Env, deviceId: string): Promise<number> {
  const r = await env.DB.prepare("SELECT COUNT(*) AS n FROM key_packages WHERE device_id = ?").bind(deviceId).first<{ n: number }>();
  return r?.n ?? 0;
}

route("GET", "/v1/keypackages/count", true, async (_req, env, _ctx, _p, d) => json({ count: await keyPackageCount(env, d!.id) }));

route("POST", "/v1/keypackages/claim", true, async (req, env) => {
  const body = await readJson<{ device_ids?: unknown }>(req);
  if (!Array.isArray(body.device_ids) || body.device_ids.length > 50) throw new HttpError(400, "invalid device_ids");
  const packages: Record<string, string> = {};
  const missing: string[] = [];
  for (const raw of body.device_ids) {
    const id = requireId(raw, "device_id");
    // Delete-and-return makes each package single-use even under races.
    const row = await env.DB.prepare(
      `DELETE FROM key_packages WHERE id = (SELECT kp.id FROM key_packages kp JOIN devices dv ON dv.id = kp.device_id
        WHERE kp.device_id = ? AND dv.revoked_at IS NULL ORDER BY kp.id LIMIT 1) RETURNING data`,
    )
      .bind(id)
      .first<{ data: string }>();
    if (row) packages[id] = row.data;
    else missing.push(id);
  }
  return json({ packages, missing });
});

// ---------- conversations ----------

async function requireMember(env: Env, conversationId: string, userId: string): Promise<void> {
  const row = await env.DB.prepare("SELECT 1 FROM conversation_members WHERE conversation_id = ? AND user_id = ?")
    .bind(conversationId, userId)
    .first();
  if (!row) throw new HttpError(404, "no such conversation");
}

route("POST", "/v1/conversations", true, async (req, env, _ctx, _p, d) => {
  const body = await readJson(req);
  const id = requireId(body.conversation_id, "conversation_id");
  const members = new Set<string>([d!.user_id]);
  if (!Array.isArray(body.member_user_ids) || body.member_user_ids.length > 50) throw new HttpError(400, "invalid member_user_ids");
  for (const m of body.member_user_ids) members.add(requireId(m, "user id"));
  const known = await env.DB.prepare(`SELECT COUNT(*) AS n FROM users WHERE id IN (${[...members].map(() => "?").join(",")})`)
    .bind(...members)
    .first<{ n: number }>();
  if (known?.n !== members.size) throw new HttpError(400, "unknown user in member list");
  const exists = await env.DB.prepare("SELECT 1 FROM conversations WHERE id = ?").bind(id).first();
  if (exists) throw new HttpError(409, "conversation exists");
  await env.DB.batch([
    env.DB.prepare("INSERT INTO conversations (id, created_by, created_at) VALUES (?, ?, ?)").bind(id, d!.user_id, now()),
    ...[...members].map((u) => env.DB.prepare("INSERT INTO conversation_members (conversation_id, user_id) VALUES (?, ?)").bind(id, u)),
  ]);
  return json({ ok: true });
});

route("GET", "/v1/conversations", true, async (_req, env, _ctx, _p, d) => {
  const rows = await env.DB.prepare(
    `SELECT c.id, c.created_by, c.created_at, GROUP_CONCAT(m2.user_id) AS members
     FROM conversations c
     JOIN conversation_members m ON m.conversation_id = c.id AND m.user_id = ?
     JOIN conversation_members m2 ON m2.conversation_id = c.id
     GROUP BY c.id ORDER BY c.created_at`,
  )
    .bind(d!.user_id)
    .all<{ id: string; created_by: string; created_at: number; members: string }>();
  const out = await Promise.all(
    rows.results.map(async (r) => ({
      id: r.id,
      created_by: r.created_by,
      created_at: r.created_at,
      member_user_ids: r.members.split(","),
      latest_seq: await env.CONVERSATION.get(env.CONVERSATION.idFromName(r.id)).latestSeq(),
    })),
  );
  return json({ conversations: out });
});

route("POST", "/v1/conversations/([A-Za-z0-9_-]+)/members", true, async (req, env, _ctx, [id], d) => {
  await requireMember(env, id, d!.user_id);
  const body = await readJson(req);
  const add = Array.isArray(body.add_user_ids) ? body.add_user_ids.map((u) => requireId(u, "user id")) : [];
  const remove = Array.isArray(body.remove_user_ids) ? body.remove_user_ids.map((u) => requireId(u, "user id")) : [];
  await env.DB.batch([
    ...add.map((u) => env.DB.prepare("INSERT OR IGNORE INTO conversation_members (conversation_id, user_id) SELECT ?, id FROM users WHERE id = ?").bind(id, u)),
    ...remove.map((u) => env.DB.prepare("DELETE FROM conversation_members WHERE conversation_id = ? AND user_id = ?").bind(id, u)),
  ]);
  return json({ ok: true });
});

route("POST", "/v1/conversations/([A-Za-z0-9_-]+)/messages", true, async (req, env, ctx, [id], d) => {
  await requireMember(env, id, d!.user_id);
  const body = await readJson(req);
  const kind = body.kind;
  if (kind !== "app" && kind !== "commit") throw new HttpError(400, "kind must be app or commit");
  const epoch = body.epoch;
  if (!Number.isSafeInteger(epoch) || (epoch as number) < 0) throw new HttpError(400, "invalid epoch");
  const data = requireString(body.data, "data", 1_500_000);
  b64decode(data);
  // Receipts and typing indicators set push: false so they never show a
  // notification (the extension can’t suppress one once it arrives).
  const push = kind === "app" && body.push !== false;

  const conv = env.CONVERSATION.get(env.CONVERSATION.idFromName(id));
  const result = await conv.append(kind, d!.id, epoch as number, data, now());
  if (!result.ok) throw new HttpError(409, "epoch moved on", { current_epoch: result.currentEpoch });

  // Welcomes go to the specific devices being added.
  const welcome = body.welcome as { device_ids?: unknown; data?: unknown } | undefined;
  const welcomedDevices: string[] = [];
  if (kind === "commit" && welcome) {
    const wdata = requireString(welcome.data, "welcome.data", 1_500_000);
    if (!Array.isArray(welcome.device_ids)) throw new HttpError(400, "welcome.device_ids required");
    for (const raw of welcome.device_ids) welcomedDevices.push(requireId(raw, "device id"));
    if (welcomedDevices.length) {
      await env.DB.batch(
        welcomedDevices.map((dev) =>
          env.DB.prepare(
            `INSERT INTO welcomes (device_id, conversation_id, seq, data, created_at)
             SELECT ?, ?, ?, ?, ? WHERE EXISTS (SELECT 1 FROM devices WHERE id = ? AND revoked_at IS NULL)`,
          ).bind(dev, id, result.seq, wdata, now(), dev),
        ),
      );
    }
  }

  ctx.waitUntil(fanOut(env, id, d!.id, result.seq, push, data, welcomedDevices));
  return json({ seq: result.seq, epoch: result.epoch });
});

route("GET", "/v1/conversations/([A-Za-z0-9_-]+)/messages", true, async (req, env, _ctx, [id], d) => {
  await requireMember(env, id, d!.user_id);
  const url = new URL(req.url);
  const after = Math.max(0, Number(url.searchParams.get("after") ?? 0) | 0);
  const limit = Math.min(500, Math.max(1, Number(url.searchParams.get("limit") ?? 200) | 0));
  const conv = env.CONVERSATION.get(env.CONVERSATION.idFromName(id));
  const res = await conv.list(after, limit);
  // A device never processes its own messages (MLS can’t decrypt them); mark
  // them so the client can skip.
  return json({
    epoch: res.epoch,
    messages: res.messages.map((m) => ({ ...m, own: m.sender_device_id === d!.id })),
  });
});

// Typing indicators: forwarded to members’ open connections, never stored or
// pushed. They carry no content, only whether someone is typing.
route("POST", "/v1/conversations/([A-Za-z0-9_-]+)/typing", true, async (req, env, ctx, [id], d) => {
  await requireMember(env, id, d!.user_id);
  const body = await readJson(req);
  const typing = body.typing === true;
  const devices = await memberDevices(env, id);
  const msg = JSON.stringify({ type: "typing", conversation_id: id, user_id: d!.user_id, typing });
  ctx.waitUntil(
    Promise.all(
      devices
        .filter((x) => x.device_id !== d!.id)
        .map((x) => env.MAILBOX.get(env.MAILBOX.idFromName(x.device_id)).notify(msg).catch(() => 0)),
    ),
  );
  return json({ ok: true });
});

route("GET", "/v1/welcomes", true, async (_req, env, _ctx, _p, d) => {
  const rows = await env.DB.prepare("SELECT id, conversation_id, seq, data, created_at FROM welcomes WHERE device_id = ? ORDER BY id")
    .bind(d!.id)
    .all();
  return json({ welcomes: rows.results });
});

route("POST", "/v1/welcomes/ack", true, async (req, env, _ctx, _p, d) => {
  const body = await readJson(req);
  if (!Array.isArray(body.ids)) throw new HttpError(400, "ids required");
  const ids = body.ids.filter((x): x is number => Number.isSafeInteger(x));
  if (ids.length) {
    await env.DB.batch(ids.map((wid) => env.DB.prepare("DELETE FROM welcomes WHERE id = ? AND device_id = ?").bind(wid, d!.id)));
  }
  return json({ ok: true });
});

async function memberDevices(env: Env, conversationId: string): Promise<Array<{ device_id: string; platform: string; push_token: string | null }>> {
  const rows = await env.DB.prepare(
    `SELECT d.id AS device_id, d.platform, d.push_token FROM devices d
     JOIN conversation_members m ON m.user_id = d.user_id
     WHERE m.conversation_id = ? AND d.revoked_at IS NULL`,
  )
    .bind(conversationId)
    .all<{ device_id: string; platform: string; push_token: string | null }>();
  return rows.results;
}

async function fanOut(
  env: Env,
  conversationId: string,
  senderDevice: string,
  seq: number,
  push: boolean,
  data: string,
  welcomed: string[],
): Promise<void> {
  const devices = await memberDevices(env, conversationId);
  const targets = new Set([...devices.map((x) => x.device_id), ...welcomed]);
  targets.delete(senderDevice);
  const nudge = JSON.stringify({ type: "message", conversation_id: conversationId, seq });
  const welcomeNudge = JSON.stringify({ type: "welcome", conversation_id: conversationId });
  await Promise.all(
    [...targets].map(async (devId) => {
      const box = env.MAILBOX.get(env.MAILBOX.idFromName(devId));
      await box.notify(welcomed.includes(devId) ? welcomeNudge : nudge).catch(() => 0);
      // Only visible messages notify. Always push: a socket
      // may look open while iOS has already suspended the app.
      const dev = devices.find((x) => x.device_id === devId);
      if (push && dev?.push_token) {
        const outcome = await sendPush(env, { ...dev, push_token: dev.push_token }, conversationId, seq, data);
        if (outcome === "unregistered") {
          await env.DB.prepare("UPDATE devices SET push_token = NULL WHERE id = ?").bind(devId).run();
        }
      }
    }),
  );
}

async function broadcastDirectoryChange(env: Env, userId: string): Promise<void> {
  // Tell everyone who shares a conversation with this user to refresh the
  // directory (and show “Name added a new device”).
  const rows = await env.DB.prepare(
    `SELECT DISTINCT d.id FROM devices d
     JOIN conversation_members m ON m.user_id = d.user_id
     WHERE d.revoked_at IS NULL AND m.conversation_id IN (SELECT conversation_id FROM conversation_members WHERE user_id = ?)`,
  )
    .bind(userId)
    .all<{ id: string }>();
  const msg = JSON.stringify({ type: "directory", user_id: userId });
  await Promise.all(rows.results.map((r) => env.MAILBOX.get(env.MAILBOX.idFromName(r.id)).notify(msg).catch(() => 0)));
}

// ---------- live connection ----------

route("GET", "/v1/connect", true, async (req, env, _ctx, _p, d) => {
  if (req.headers.get("Upgrade") !== "websocket") throw new HttpError(426, "expected websocket");
  return env.MAILBOX.get(env.MAILBOX.idFromName(d!.id)).fetch(req);
});

// ---------- backups ----------

const LABEL = "(account|history/[A-Za-z0-9_.-]{1,64})";

route("PUT", `/v1/backups/${LABEL}`, true, async (req, env, _ctx, [label], d) => {
  const body = await readJson(req);
  const data = requireString(body.data, "data", 20_000_000);
  b64decode(data);
  await env.DB.prepare(
    `INSERT INTO backups (user_id, label, data, updated_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(user_id, label) DO UPDATE SET data = excluded.data, updated_at = excluded.updated_at`,
  )
    .bind(d!.user_id, label, data, now())
    .run();
  if (label === "account") {
    await env.DB.prepare("UPDATE users SET sealed_account = ? WHERE id = ?").bind(data, d!.user_id).run();
  }
  return json({ ok: true });
});

route("GET", "/v1/backups", true, async (_req, env, _ctx, _p, d) => {
  const rows = await env.DB.prepare("SELECT label, updated_at, LENGTH(data) AS size FROM backups WHERE user_id = ? ORDER BY label")
    .bind(d!.user_id)
    .all();
  return json({ backups: rows.results });
});

// ---------- attachments ----------
//
// Ciphertext only: clients encrypt each file with a random key that travels
// inside the MLS message. Caps keep usage inside R2’s free tier; past them,
// uploads fail with 507 and downloads with 429 until next month.

function period(): string {
  return new Date().toISOString().slice(0, 7);
}

/** Atomically counts one operation; returns false if it would pass the cap. */
async function takeQuota(env: Env, name: string, cap: number): Promise<boolean> {
  const row = await env.DB.prepare(
    `INSERT INTO usage_counters (period, name, value) VALUES (?1, ?2, 1)
     ON CONFLICT(period, name) DO UPDATE SET value = value + 1
     WHERE value < ?3
     RETURNING value`,
  )
    .bind(period(), name, cap)
    .first<{ value: number }>();
  return row !== null && row.value <= cap;
}

route("POST", "/v1/blobs", true, async (req, env, _ctx, _p, d) => {
  const len = Number(req.headers.get("content-length") ?? 0);
  if (len > MAX_BLOB_BYTES) throw new HttpError(413, "attachment too large");
  const bytes = await req.arrayBuffer();
  if (bytes.byteLength === 0 || bytes.byteLength > MAX_BLOB_BYTES) throw new HttpError(413, "attachment too large or empty");

  const stored = await env.DB.prepare("SELECT COALESCE(SUM(size), 0) AS total FROM attachments").first<{ total: number }>();
  if ((stored?.total ?? 0) + bytes.byteLength > Number(env.ATTACHMENT_STORAGE_CAP_BYTES)) {
    throw new HttpError(507, "attachment storage is full");
  }
  if (!(await takeQuota(env, "uploads", Number(env.ATTACHMENT_MONTHLY_UPLOADS_CAP)))) {
    throw new HttpError(507, "monthly attachment upload limit reached");
  }

  const id = b64encode(randomBytes(18)).replace(/\+/g, "-").replace(/\//g, "_");
  await env.ATTACHMENTS.put(id, bytes);
  await env.DB.prepare("INSERT INTO attachments (id, owner, size, created_at) VALUES (?, ?, ?, ?)")
    .bind(id, d!.user_id, bytes.byteLength, now())
    .run();
  return json({ id, size: bytes.byteLength });
});

route("GET", "/v1/blobs/([A-Za-z0-9_-]{24})", true, async (_req, env, _ctx, [id]) => {
  if (!(await takeQuota(env, "downloads", Number(env.ATTACHMENT_MONTHLY_DOWNLOADS_CAP)))) {
    throw new HttpError(429, "monthly attachment download limit reached");
  }
  const obj = await env.ATTACHMENTS.get(id);
  if (!obj) throw new HttpError(404, "no such attachment");
  return new Response(obj.body, {
    headers: { "content-type": "application/octet-stream", "cache-control": "private, max-age=31536000, immutable" },
  });
});

route("GET", "/v1/usage", true, async (_req, env) => {
  const stored = await env.DB.prepare("SELECT COALESCE(SUM(size), 0) AS total, COUNT(*) AS n FROM attachments").first<{ total: number; n: number }>();
  const counters = await env.DB.prepare("SELECT name, value FROM usage_counters WHERE period = ?").bind(period()).all<{ name: string; value: number }>();
  const c = Object.fromEntries(counters.results.map((r) => [r.name, r.value]));
  return json({
    period: period(),
    attachments: { count: stored?.n ?? 0, bytes: stored?.total ?? 0, cap_bytes: Number(env.ATTACHMENT_STORAGE_CAP_BYTES) },
    uploads: { count: c.uploads ?? 0, cap: Number(env.ATTACHMENT_MONTHLY_UPLOADS_CAP) },
    downloads: { count: c.downloads ?? 0, cap: Number(env.ATTACHMENT_MONTHLY_DOWNLOADS_CAP) },
  });
});
