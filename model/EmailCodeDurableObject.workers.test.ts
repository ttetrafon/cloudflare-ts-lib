/// <reference types="@cloudflare/vitest-plugin/types" />
import { runDurableObjectAlarm } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import type { TestEmailCodeDurableObject } from "../test/worker";

// The test Worker always has the binding, so whether to run is decided by the host's own Wrangler config: this
// library is mounted at `<host>/library/lib-cf`. A glob, so that a host without that file skips instead of failing.
// @ts-ignore `import.meta.glob` is Vite's; hosts need not include its types
const hostConfigs: Record<string, string> = import.meta.glob("../../../wrangler.{json,jsonc}", { query: "?raw", import: "default", eager: true });
const hostUsesEmailCode = Object.values(hostConfigs).some((config) =>
  /"name"\s*:\s*"EMAIL_CODE_DO"/.test(config.replace(/^\s*(\/\/.*|\/\*[\s\S]*?\*\/)/gm, "")), // ignores commented-out bindings
);

// Typed here because the host's generated `Env` has no `EMAIL_CODE_DO` when it does not use it
const { EMAIL_CODE_DO } = env as unknown as { EMAIL_CODE_DO: DurableObjectNamespace<TestEmailCodeDurableObject> };
const newStub = () => EMAIL_CODE_DO.get(EMAIL_CODE_DO.newUniqueId());

describe.skipIf(!hostUsesEmailCode)("EmailCodeDurableObject in workerd", () => {
  it("exchanges a code for a token over RPC, and forgets on alarm", async () => {
    const stub = newStub();
    const issued = await stub.requestCode();
    if (!issued.ok) throw new Error("no code");
    expect(await stub.requestCode()).toMatchObject({ ok: false });

    const verified = await stub.verifyCode(issued.code);
    if (!verified.ok) throw new Error("not verified");
    expect(await stub.verifyCode(issued.code)).toEqual({ ok: false });
    expect(await stub.checkToken(verified.token)).toBe(true);

    expect(await runDurableObjectAlarm(stub)).toBe(true);
    expect(await stub.checkToken(verified.token)).toBe(false);
  });
});
