import type { Conversation, Mailbox } from "./objects";

export interface Env {
  DB: D1Database;
  CONVERSATION: DurableObjectNamespace<Conversation>;
  MAILBOX: DurableObjectNamespace<Mailbox>;
  ATTACHMENTS: R2Bucket;
  ATTACHMENT_STORAGE_CAP_BYTES: string;
  ATTACHMENT_MONTHLY_UPLOADS_CAP: string;
  ATTACHMENT_MONTHLY_DOWNLOADS_CAP: string;
  APNS_TOPIC: string;
  APNS_HOST: string;
  BOOTSTRAP_INVITE?: string;
  APNS_KEY_ID?: string;
  APNS_TEAM_ID?: string;
  APNS_PRIVATE_KEY?: string;
}
