import { env, SELF } from "cloudflare:test";
import { beforeEach, describe, expect, it } from "vitest";
import { certMessage, registrationMessage, verifyCert, verifyEd25519, type DeviceCertificate } from "../src/crypto";
import { b64decode, b64encode } from "../src/util";
import vectors from "./fixtures/rust-vectors.json";

const BASE = "https://relay.test";

async function call(method: string, path: string, body?: unknown, token?: string): Promise<{ status: number; body: any }> {
  const res = await SELF.fetch(BASE + path, {
    method,
    headers: { "content-type": "application/json", ...(token ? { authorization: `Bearer ${token}` } : {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

/** A stand-in for the Rust core: same byte layouts, Web Crypto keys. */
class TestAccount {
  constructor(
    public userId: string,
    private key: CryptoKeyPair,
    public publicKey: string,
  ) {}

  static async create(userId: string): Promise<TestAccount> {
    const key = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const raw = (await crypto.subtle.exportKey("raw", key.publicKey)) as ArrayBuffer;
    return new TestAccount(userId, key, b64encode(raw));
  }

  async sign(msg: Uint8Array): Promise<string> {
    return b64encode(await crypto.subtle.sign({ name: "Ed25519" }, this.key.privateKey, msg));
  }

  async cert(deviceId: string): Promise<DeviceCertificate> {
    const c: DeviceCertificate = {
      user_id: this.userId,
      device_id: deviceId,
      device_signature_key: b64encode(crypto.getRandomValues(new Uint8Array(32))),
      account_public_key: this.publicKey,
      issued_at: 1_765_000_000,
      signature: "",
    };
    c.signature = await this.sign(certMessage(c));
    return c;
  }

  async registration(deviceId: string) {
    const { body } = await call("POST", "/v1/challenge");
    const cert = await this.cert(deviceId);
    const sig = await this.sign(registrationMessage(this.userId, deviceId, b64decode(body.nonce)));
    return { cert, nonce: body.nonce as string, registration_signature: sig };
  }

  async signup(invite: string, name: string, deviceId: string) {
    const reg = await this.registration(deviceId);
    return call("POST", "/v1/signup", {
      ...reg,
      invite_code: invite,
      display_name: name,
      platform: "ios",
      recovery_token_hash: b64encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`token-${this.userId}`)))),
      sealed_account: b64encode(new TextEncoder().encode(`sealed-${this.userId}`)),
    });
  }
}

beforeEach(async () => {
  // Storage persists across tests in this runner; start each from empty.
  const tables = ["attachments", "usage_counters", "welcomes", "key_packages", "conversation_members", "conversations", "backups", "challenges", "devices", "invites", "users"];
  await env.DB.batch(tables.map((t) => env.DB.prepare(`DELETE FROM ${t}`)));
});

const blob = (s: string) => b64encode(new TextEncoder().encode(s));

async function twoPeople() {
  const sam = await TestAccount.create("user-sam-0001");
  const ana = await TestAccount.create("user-ana-0001");
  const s = await sam.signup("FIRST-ADMIN-CODE", "Sam", "dev-sam-phone");
  expect(s.status).toBe(200);
  const invite = await call("POST", "/v1/invites", {}, s.body.device_token);
  const a = await ana.signup(invite.body.code, "Ana", "dev-ana-phone");
  expect(a.status).toBe(200);
  return { sam, ana, samToken: s.body.device_token as string, anaToken: a.body.device_token as string, invite: invite.body.code as string };
}

describe("signatures from the Rust core", () => {
  it("verifies a Rust-made certificate and registration signature", async () => {
    await verifyCert(vectors.cert);
    const ok = await verifyEd25519(
      b64decode(vectors.cert.account_public_key),
      registrationMessage(vectors.cert.user_id, vectors.cert.device_id, b64decode(vectors.nonce)),
      b64decode(vectors.registration_signature),
    );
    expect(ok).toBe(true);
    await expect(verifyCert({ ...vectors.cert, device_id: "other" })).rejects.toThrow();
  });
});

describe("sign-up and devices", () => {
  it("makes the first person admin even with a database invite", async () => {
    await env.DB.prepare("INSERT INTO invites (code_hash, created_at) VALUES (?, 0)")
      .bind(b64encode(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("SEED-CODE")))))
      .run();
    const first = await TestAccount.create("user-first-01");
    const r = await first.signup("SEED-CODE", "First", "dev-first-001");
    expect(r.status).toBe(200);
    expect(r.body.is_admin).toBe(true);
  });

  it("bootstraps the first admin and then requires invites", async () => {
    const { invite, samToken } = await twoPeople();
    const me = await call("GET", "/v1/me", undefined, samToken);
    expect(me.body.user.is_admin).toBe(1);

    const jo = await TestAccount.create("user-jo-00001");
    expect((await jo.signup(invite, "Jo", "dev-jo-phone")).status).toBe(403); // already used
    expect((await jo.signup("FIRST-ADMIN-CODE", "Jo", "dev-jo-phone")).status).toBe(403); // bootstrap only works once
  });

  it("non-admins can’t create invites", async () => {
    const { anaToken } = await twoPeople();
    expect((await call("POST", "/v1/invites", {}, anaToken)).status).toBe(403);
  });

  it("registers a new device only with the account key, and never twice per challenge", async () => {
    const { sam } = await twoPeople();
    const good = await sam.registration("dev-sam-laptop");
    expect((await call("POST", "/v1/devices/register", { ...good, platform: "desktop" })).status).toBe(200);
    // Replay of the same challenge fails.
    expect((await call("POST", "/v1/devices/register", { ...good, platform: "desktop" })).status).toBe(400);

    // An impostor key claiming Sam’s user id.
    const impostor = await TestAccount.create("user-sam-0001");
    const bad = await impostor.registration("dev-evil-0001");
    const r = await call("POST", "/v1/devices/register", { ...bad, platform: "ios" });
    expect(r.status).toBe(403);
  });

  it("revoked devices lose access", async () => {
    const { sam, samToken } = await twoPeople();
    const reg = await sam.registration("dev-sam-old01");
    const old = await call("POST", "/v1/devices/register", { ...reg, platform: "ios" });
    expect((await call("DELETE", "/v1/devices/dev-sam-old01", undefined, samToken)).status).toBe(200);
    expect((await call("GET", "/v1/me", undefined, old.body.device_token)).status).toBe(401);
    const dir = await call("GET", "/v1/directory", undefined, samToken);
    const samEntry = dir.body.users.find((u: any) => u.id === "user-sam-0001");
    expect(samEntry.devices.map((d: any) => d.device_id)).toEqual(["dev-sam-phone"]);
  });
});

describe("key packages", () => {
  it("are single-use", async () => {
    const { samToken, anaToken } = await twoPeople();
    await call("POST", "/v1/keypackages", { packages: [blob("kp1"), blob("kp2")] }, anaToken);
    const c1 = await call("POST", "/v1/keypackages/claim", { device_ids: ["dev-ana-phone"] }, samToken);
    const c2 = await call("POST", "/v1/keypackages/claim", { device_ids: ["dev-ana-phone"] }, samToken);
    const c3 = await call("POST", "/v1/keypackages/claim", { device_ids: ["dev-ana-phone"] }, samToken);
    expect([c1.body.packages["dev-ana-phone"], c2.body.packages["dev-ana-phone"]]).toEqual([blob("kp1"), blob("kp2")]);
    expect(c3.body.missing).toEqual(["dev-ana-phone"]);
  });
});

describe("conversations", () => {
  it("orders commits by epoch and stores messages", async () => {
    const { samToken, anaToken } = await twoPeople();
    const create = await call("POST", "/v1/conversations", { conversation_id: "conv-0000001", member_user_ids: ["user-ana-0001"] }, samToken);
    expect(create.status).toBe(200);

    const c1 = await call(
      "POST",
      "/v1/conversations/conv-0000001/messages",
      { kind: "commit", epoch: 0, data: blob("commit-a"), welcome: { device_ids: ["dev-ana-phone"], data: blob("welcome") } },
      samToken,
    );
    expect(c1.body).toEqual({ seq: 1, epoch: 1 });
    // A second commit at epoch 0 loses.
    const loser = await call("POST", "/v1/conversations/conv-0000001/messages", { kind: "commit", epoch: 0, data: blob("commit-b") }, anaToken);
    expect(loser.status).toBe(409);
    expect(loser.body.current_epoch).toBe(1);

    const m = await call("POST", "/v1/conversations/conv-0000001/messages", { kind: "app", epoch: 1, data: blob("hello") }, samToken);
    expect(m.body.seq).toBe(2);

    const welcomes = await call("GET", "/v1/welcomes", undefined, anaToken);
    expect(welcomes.body.welcomes).toHaveLength(1);
    expect(welcomes.body.welcomes[0].seq).toBe(1);
    await call("POST", "/v1/welcomes/ack", { ids: [welcomes.body.welcomes[0].id] }, anaToken);
    expect((await call("GET", "/v1/welcomes", undefined, anaToken)).body.welcomes).toHaveLength(0);

    const list = await call("GET", "/v1/conversations/conv-0000001/messages?after=0", undefined, anaToken);
    expect(list.body.messages.map((x: any) => [x.seq, x.kind, x.own])).toEqual([
      [1, "commit", false],
      [2, "app", false],
    ]);
    const mine = await call("GET", "/v1/conversations/conv-0000001/messages?after=1", undefined, samToken);
    expect(mine.body.messages[0].own).toBe(true);

    const convs = await call("GET", "/v1/conversations", undefined, anaToken);
    expect(convs.body.conversations[0].latest_seq).toBe(2);
  });

  it("hides conversations from non-members", async () => {
    const { samToken, invite: _ } = await twoPeople();
    await call("POST", "/v1/conversations", { conversation_id: "conv-private1", member_user_ids: [] }, samToken);
    const inv = await call("POST", "/v1/invites", {}, samToken);
    const jo = await TestAccount.create("user-jo-00001");
    const joToken = (await jo.signup(inv.body.code, "Jo", "dev-jo-phone")).body.device_token;
    expect((await call("GET", "/v1/conversations/conv-private1/messages", undefined, joToken)).status).toBe(404);
    expect((await call("POST", "/v1/conversations/conv-private1/messages", { kind: "app", epoch: 0, data: blob("x") }, joToken)).status).toBe(404);
  });
});

describe("recovery", () => {
  it("returns the sealed account only for the right token, and locks after repeated failures", async () => {
    await twoPeople();
    const right = b64encode(new TextEncoder().encode("token-user-ana-0001"));
    const wrong = b64encode(new TextEncoder().encode("nope"));
    for (let i = 0; i < 4; i++) {
      expect((await call("POST", "/v1/recovery/fetch", { user_id: "user-ana-0001", recovery_token: wrong })).status).toBe(403);
    }
    const ok = await call("POST", "/v1/recovery/fetch", { user_id: "user-ana-0001", recovery_token: right });
    expect(ok.status).toBe(200);
    expect(ok.body.sealed_account).toBe(blob("sealed-user-ana-0001"));

    for (let i = 0; i < 5; i++) await call("POST", "/v1/recovery/fetch", { user_id: "user-ana-0001", recovery_token: wrong });
    expect((await call("POST", "/v1/recovery/fetch", { user_id: "user-ana-0001", recovery_token: right })).status).toBe(429);
    // Unknown users look the same as wrong tokens.
    expect((await call("POST", "/v1/recovery/fetch", { user_id: "user-nobody01", recovery_token: right })).status).toBe(403);
  });

  it("stores history backups that recovery returns", async () => {
    const { anaToken } = await twoPeople();
    expect((await call("PUT", "/v1/backups/history/2026-12", { data: blob("h1") }, anaToken)).status).toBe(200);
    const right = b64encode(new TextEncoder().encode("token-user-ana-0001"));
    const r = await call("POST", "/v1/recovery/fetch", { user_id: "user-ana-0001", recovery_token: right });
    expect(r.body.backups.map((b: any) => b.label)).toEqual(["history/2026-12"]);
  });
});

describe("attachments", () => {
  it("round-trips ciphertext larger than one chunk", async () => {
    const { samToken, anaToken } = await twoPeople();
    const bytes = crypto.getRandomValues(new Uint8Array(65536));
    const big = new Uint8Array(2_500_000);
    for (let i = 0; i < big.length; i += bytes.length) big.set(bytes.subarray(0, Math.min(bytes.length, big.length - i)), i);
    const up = await SELF.fetch(`${BASE}/v1/blobs`, { method: "POST", headers: { authorization: `Bearer ${samToken}` }, body: big });
    const { id } = (await up.json()) as { id: string };
    const down = await SELF.fetch(`${BASE}/v1/blobs/${id}`, { headers: { authorization: `Bearer ${anaToken}` } });
    const got = new Uint8Array(await down.arrayBuffer());
    expect(got.length).toBe(big.length);
    expect(got[2_499_999]).toBe(big[2_499_999]);
  });

  it("refuses uploads past the storage cap and the monthly caps", async () => {
    const { samToken } = await twoPeople();
    const up = (n: number) =>
      SELF.fetch(`${BASE}/v1/blobs`, { method: "POST", headers: { authorization: `Bearer ${samToken}` }, body: new Uint8Array(n) });
    const a = await up(2_500_000);
    expect(a.status).toBe(200);
    expect((await up(2_500_000)).status).toBe(200);
    // 5 MB stored; another 2.5 MB would pass the 6 MB cap.
    expect((await up(2_500_000)).status).toBe(507);
    // Third upload this month is allowed by count, the fourth is not.
    expect((await up(10)).status).toBe(200);
    expect((await up(10)).status).toBe(507);

    const { id } = (await a.json()) as { id: string };
    const get = () => SELF.fetch(`${BASE}/v1/blobs/${id}`, { headers: { authorization: `Bearer ${samToken}` } });
    for (let i = 0; i < 4; i++) expect((await get()).status).toBe(200);
    expect((await get()).status).toBe(429);

    const usage = await call("GET", "/v1/usage", undefined, samToken);
    expect(usage.body.uploads.count).toBe(3);
    expect(usage.body.attachments.bytes).toBe(5_000_010);
  });
});

describe("live connection", () => {
  it("nudges a connected device when a message arrives", async () => {
    const { samToken, anaToken } = await twoPeople();
    await call("POST", "/v1/conversations", { conversation_id: "conv-live0001", member_user_ids: ["user-ana-0001"] }, samToken);
    const res = await SELF.fetch(`${BASE}/v1/connect`, { headers: { Upgrade: "websocket", authorization: `Bearer ${anaToken}` } });
    expect(res.status).toBe(101);
    const ws = res.webSocket!;
    ws.accept();
    const got = new Promise<string>((resolve) => ws.addEventListener("message", (e) => resolve(e.data as string)));
    await call("POST", "/v1/conversations/conv-live0001/messages", { kind: "app", epoch: 0, data: blob("hi") }, samToken);
    expect(JSON.parse(await got)).toEqual({ type: "message", conversation_id: "conv-live0001", seq: 1 });
    ws.close();
  });

  it("forwards typing indicators to connected members without storing them", async () => {
    const { samToken, anaToken } = await twoPeople();
    await call("POST", "/v1/conversations", { conversation_id: "conv-typing01", member_user_ids: ["user-ana-0001"] }, samToken);
    const res = await SELF.fetch(`${BASE}/v1/connect`, { headers: { Upgrade: "websocket", authorization: `Bearer ${anaToken}` } });
    const ws = res.webSocket!;
    ws.accept();
    const got = new Promise<string>((resolve) => ws.addEventListener("message", (e) => resolve(e.data as string)));
    expect((await call("POST", "/v1/conversations/conv-typing01/typing", { typing: true }, samToken)).status).toBe(200);
    expect(JSON.parse(await got)).toEqual({ type: "typing", conversation_id: "conv-typing01", user_id: "user-sam-0001", typing: true });
    ws.close();
    const log = await call("GET", "/v1/conversations/conv-typing01/messages?after=0", undefined, anaToken);
    expect(log.body.messages).toHaveLength(0);
  });

  it("rejects connections without a valid token", async () => {
    const res = await SELF.fetch(`${BASE}/v1/connect`, { headers: { Upgrade: "websocket", authorization: "Bearer nope" } });
    expect(res.status).toBe(401);
  });
});
