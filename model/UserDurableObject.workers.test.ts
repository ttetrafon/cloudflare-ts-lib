/// <reference types="@cloudflare/vitest-plugin/types" />
import { evictDurableObject, runDurableObjectAlarm, runInDurableObject } from "cloudflare:test";
import { env } from "cloudflare:workers";
import { describe, expect, it } from "vitest";
import { sha256 } from "library/lib-be/security/conversions";

// These run inside workerd with the real Durable Object runtime: real SqlStorage, real RPC, real alarms and
// eviction. Policy details (expiry, grace period, reuse detection) are covered by the Node tests in
// UserDurableObject.test.ts, which can control the clock.

const JKT = "key-1";
let counter = 0;
const jti = () => `jti-${++counter}`;
const newStub = () => env.USER_DO.get(env.USER_DO.newUniqueId());

async function login(stub: ReturnType<typeof newStub>) {
  const result = await stub.createSession(JKT, jti(), "phone");
  if (!result.ok) throw new Error("login failed");
  return result;
}

describe("UserDurableObject in workerd", () => {
  describe("RPC", () => {
    it("round-trips a full session lifecycle through a stub", async () => {
      const stub = newStub();
      const { sid, refreshToken } = await login(stub);

      expect(await stub.verify(sid, JKT)).toEqual({ ok: true });

      const rotated = await stub.refresh(sid, refreshToken, JKT, jti());
      expect(rotated.ok).toBe(true);
      if (!rotated.ok) return;
      expect(rotated.sid).toBe(sid);
      expect(rotated.refreshToken).not.toBe(refreshToken);

      const list = await stub.listSessions();
      expect(list).toHaveLength(1);
      expect(list[0]).toMatchObject({ sid, jkt: JKT, deviceLabel: "phone" });
      expect(Object.keys(list[0]!).sort()).toEqual(["createdAt", "deviceLabel", "jkt", "lastSeen", "sid"]);

      expect(await stub.revoke(sid)).toBe(true);
      expect(await stub.verify(sid, JKT)).toEqual({ ok: false, reason: "unknown_session" });
    });

    it("returns expected failures as values, not exceptions", async () => {
      const stub = newStub();
      const { sid } = await login(stub);

      expect(await stub.refresh(sid, "wrong", JKT, jti())).toEqual({ ok: false, reason: "invalid_token" });
      expect(await stub.refresh("nope", "x", JKT, jti())).toEqual({ ok: false, reason: "unknown_session" });
      expect(await stub.verify(sid, "other-key")).toEqual({ ok: false, reason: "key_mismatch" });
      expect(await stub.createSession(JKT, "dup")).toMatchObject({ ok: true });
      expect(await stub.createSession(JKT, "dup")).toEqual({ ok: false, reason: "replay" });
    });

    it("keeps users apart: each name/id is its own object with its own sessions", async () => {
      const a = env.USER_DO.get(env.USER_DO.idFromName("user-a"));
      const b = env.USER_DO.get(env.USER_DO.idFromName("user-b"));
      const { sid } = await login(a);

      expect(await a.listSessions()).toHaveLength(1);
      expect(await b.listSessions()).toHaveLength(0);
      expect(await b.verify(sid, JKT)).toEqual({ ok: false, reason: "unknown_session" });

      await a.revokeAll();
    });
  });

  describe("storage", () => {
    it("creates the sessions table on first use", async () => {
      const stub = newStub();
      await stub.listSessions();

      const tables = await runInDurableObject(stub, (_instance, state) =>
        state.storage.sql.exec<{ name: string }>(`SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'sessions'`).toArray());
      expect(tables).toEqual([{ name: "sessions" }]);
    });

    it("persists only the hash of the refresh token", async () => {
      const stub = newStub();
      const { sid, refreshToken } = await login(stub);

      const row = await runInDurableObject(stub, (_instance, state) =>
        state.storage.sql.exec(`SELECT * FROM sessions WHERE sid = ?`, sid).one());

      expect(row.refresh_hash).toBe(await sha256(refreshToken));
      expect(JSON.stringify(row)).not.toContain(refreshToken);
    });
  });

  describe("alarm", () => {
    it("is scheduled by createSession", async () => {
      const stub = newStub();
      await login(stub);

      const alarm = await runInDurableObject(stub, (_instance, state) => state.storage.getAlarm());
      expect(alarm).toBeGreaterThan(Date.now());
    });

    it("removes expired sessions when it fires, and keeps live ones", async () => {
      const stub = newStub();
      const dead = await login(stub);
      const alive = await login(stub);

      // Age one session instead of waiting: its absolute lifetime ended long ago
      await runInDurableObject(stub, (_instance, state) => {
        state.storage.sql.exec(`UPDATE sessions SET expires_abs = 1 WHERE sid = ?`, dead.sid);
      });

      expect(await runDurableObjectAlarm(stub)).toBe(true);

      expect(await stub.verify(dead.sid, JKT)).toEqual({ ok: false, reason: "unknown_session" });
      expect(await stub.verify(alive.sid, JKT)).toEqual({ ok: true });

      // It rescheduled itself for the remaining session
      expect(await runInDurableObject(stub, (_i, state) => state.storage.getAlarm())).not.toBeNull();
    });

    it("does not reschedule once no sessions are left", async () => {
      const stub = newStub();
      const { sid } = await login(stub);
      await stub.revoke(sid);

      expect(await runDurableObjectAlarm(stub)).toBe(true); // the alarm set at login still fires
      expect(await runInDurableObject(stub, (_i, state) => state.storage.getAlarm())).toBeNull();
      expect(await runDurableObjectAlarm(stub)).toBe(false);
    });
  });

  describe("eviction", () => {
    it("keeps sessions but forgets proof ids when the object is evicted", async () => {
      const stub = newStub();
      const { sid, refreshToken } = await login(stub);
      expect((await stub.verify(sid, JKT, "p1")).ok).toBe(true);
      expect(await stub.verify(sid, JKT, "p1")).toEqual({ ok: false, reason: "replay" });

      await evictDurableObject(stub);

      // Sessions are in storage and survive; the in-memory replay set is gone (documented trade-off)
      expect((await stub.verify(sid, JKT, "p1")).ok).toBe(true);
      expect((await stub.refresh(sid, refreshToken, JKT, jti())).ok).toBe(true);
    });
  });

  describe("concurrency", () => {
    it("lets only one of two parallel requests with the same proof id through", async () => {
      const stub = newStub();
      const { sid, refreshToken } = await login(stub);

      const results = await Promise.all([
        stub.refresh(sid, refreshToken, JKT, "same-proof"),
        stub.refresh(sid, refreshToken, JKT, "same-proof"),
      ]);

      expect(results.filter((r) => r.ok)).toHaveLength(1);
      expect(results.filter((r) => !r.ok)).toEqual([{ ok: false, reason: "replay" }]);
    });

    it("keeps a single consistent session when two tabs refresh with the same token at once", async () => {
      const stub = newStub();
      const { sid, refreshToken } = await login(stub);

      const [a, b] = await Promise.all([
        stub.refresh(sid, refreshToken, JKT, jti()),
        stub.refresh(sid, refreshToken, JKT, jti()),
      ]);

      // The second one presents the already-rotated token inside the grace period: both are accepted
      expect(a.ok && b.ok).toBe(true);
      if (!a.ok || !b.ok) return;
      expect(a.refreshToken).not.toBe(b.refreshToken);
      expect(await stub.listSessions()).toHaveLength(1);
    });
  });
});
