import { DurableObject } from "cloudflare:workers";
import type { Env } from "./env";

export type AppendResult =
  | { ok: true; seq: number; epoch: number }
  | { ok: false; currentEpoch: number };

export interface StoredMessage {
  seq: number;
  kind: "app" | "commit";
  sender_device_id: string;
  epoch: number;
  data: string; // base64 MLS message
  created_at: number;
}

/**
 * One per conversation. Gives every message a sequence number and accepts at
 * most one commit per epoch, so all devices apply commits in the same order.
 * Durable Objects run one request at a time, which makes this check race-free.
 */
export class Conversation extends DurableObject<Env> {
  private sql: SqlStorage;

  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    this.sql = ctx.storage.sql;
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS messages (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        kind TEXT NOT NULL,
        sender_device_id TEXT NOT NULL,
        epoch INTEGER NOT NULL,
        data TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v INTEGER NOT NULL);
    `);
  }

  private epoch(): number {
    const row = this.sql.exec<{ v: number }>("SELECT v FROM meta WHERE k = 'epoch'").toArray()[0];
    return row ? row.v : 0;
  }

  append(kind: "app" | "commit", senderDeviceId: string, epoch: number, data: string, at: number): AppendResult {
    const current = this.epoch();
    if (kind === "commit") {
      if (epoch !== current) return { ok: false, currentEpoch: current };
      this.sql.exec(
        "INSERT INTO meta (k, v) VALUES ('epoch', ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
        current + 1,
      );
    }
    const row = this.sql
      .exec<{ seq: number }>(
        "INSERT INTO messages (kind, sender_device_id, epoch, data, created_at) VALUES (?, ?, ?, ?, ?) RETURNING seq",
        kind,
        senderDeviceId,
        epoch,
        data,
        at,
      )
      .one();
    return { ok: true, seq: row.seq, epoch: kind === "commit" ? current + 1 : current };
  }

  list(after: number, limit: number): { messages: StoredMessage[]; epoch: number } {
    const messages = this.sql
      .exec<Record<string, SqlStorageValue>>(
        "SELECT seq, kind, sender_device_id, epoch, data, created_at FROM messages WHERE seq > ? ORDER BY seq LIMIT ?",
        after,
        limit,
      )
      .toArray() as unknown as StoredMessage[];
    return { messages, epoch: this.epoch() };
  }

  latestSeq(): number {
    const row = this.sql.exec<{ s: number | null }>("SELECT MAX(seq) AS s FROM messages").one();
    return row.s ?? 0;
  }
}

/**
 * One per device. Holds that device’s WebSocket while the app is open and
 * nudges it when something arrives. Uses WebSocket hibernation, so an idle
 * connection costs nothing.
 */
export class Mailbox extends DurableObject<Env> {
  constructor(ctx: DurableObjectState, env: Env) {
    super(ctx, env);
    // Answered by the runtime without waking the object.
    ctx.setWebSocketAutoResponse(new WebSocketRequestResponsePair("ping", "pong"));
  }

  async fetch(request: Request): Promise<Response> {
    if (request.headers.get("Upgrade") !== "websocket") {
      return new Response("expected websocket", { status: 426 });
    }
    // One live socket per device: close older ones (stale reconnects).
    for (const old of this.ctx.getWebSockets()) {
      try {
        old.close(4000, "replaced");
      } catch {}
    }
    const pair = new WebSocketPair();
    this.ctx.acceptWebSocket(pair[1]);
    return new Response(null, { status: 101, webSocket: pair[0] });
  }

  /** Returns how many sockets received the nudge. */
  notify(payload: string): number {
    let n = 0;
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(payload);
        n++;
      } catch {}
    }
    return n;
  }

  disconnect(): void {
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.close(4001, "device revoked");
      } catch {}
    }
  }

  async webSocketMessage(): Promise<void> {
    // Clients only send pings, handled by the auto-response.
  }

  async webSocketClose(ws: WebSocket, code: number, reason: string): Promise<void> {
    try {
      ws.close(code, reason);
    } catch {}
  }
}

export const MAX_BLOB_BYTES = 25_000_000;
