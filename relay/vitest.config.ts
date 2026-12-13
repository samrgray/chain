import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";
import { defineConfig } from "vitest/config";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("./migrations");
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        miniflare: {
          bindings: {
            TEST_MIGRATIONS: migrations,
            BOOTSTRAP_INVITE: "FIRST-ADMIN-CODE",
            // Small caps so the tests can hit them.
            ATTACHMENT_STORAGE_CAP_BYTES: "6000000",
            ATTACHMENT_MONTHLY_UPLOADS_CAP: "3",
            ATTACHMENT_MONTHLY_DOWNLOADS_CAP: "4",
          },
        },
      }),
    ],
    test: { setupFiles: ["./test/apply-migrations.ts"] },
  };
});
