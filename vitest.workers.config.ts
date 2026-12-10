import { cloudflareTest } from "@cloudflare/vitest-plugin";
import { resolve } from "path";
import { defineProject } from "vitest/config";

// Runs `*.workers.test.ts` inside the Workers runtime (workerd) against test/worker.ts.
// Part of the host's Vitest `projects`; the plain `*.test.ts` files run in Node.
export default defineProject({
  plugins: [
    cloudflareTest({
      wrangler: { configPath: resolve(import.meta.dirname, "test/wrangler.jsonc") },
    }),
  ],
  resolve: {
    alias: { library: resolve(import.meta.dirname, "..") },
  },
  test: {
    name: "lib-cf-workers",
    include: ["**/*.workers.test.ts"],
    testTimeout: 30_000,
  },
});
