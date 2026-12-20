/// <reference types="@cloudflare/vitest-plugin/types" />
import { runDurableObjectAlarm } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";

const newStub = () => env.EMAIL_CODE_DO.get(env.EMAIL_CODE_DO.newUniqueId());

describe("EmailCodeDurableObject in workerd", () => {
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
