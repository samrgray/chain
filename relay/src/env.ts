import type { BlobStore, Conversation, Mailbox } from "./objects";

export interface Env {
  DB: D1Database;
  CONVERSATION: DurableObjectNamespace<Conversation>;
  MAILBOX: DurableObjectNamespace<Mailbox>;
  BLOBS: DurableObjectNamespace<BlobStore>;
  APNS_TOPIC: string;
  APNS_HOST: string;
  BOOTSTRAP_INVITE?: string;
  APNS_KEY_ID?: string;
  APNS_TEAM_ID?: string;
  APNS_PRIVATE_KEY?: string;
}
