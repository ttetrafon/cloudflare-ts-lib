import { DatabaseSync } from "node:sqlite";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ABSOLUTE_TTL_MS, IDLE_TTL_MS, JTI_WINDOW_MS, REFRESH_GRACE_MS } from "library/lib-be/constants";
import { sha256 } from "library/lib-be/security/conversions";

// The Workers runtime is not available in this test environment: stand in for the base class only.
vi.mock("cloudflare:workers", () => ({
  DurableObject: class {
    constructor(public ctx: unknown, public env: unknown) { }
  },
}));

import { UserDurableObject } from "./UserDurableObject";

/**
 * Minimal stand-in for Durable Object storage, backed by a real SQLite (node:sqlite), so the class's SQL
 * runs for real. Only the parts UserDurableObject uses are implemented.
 */
function createStorage(db: DatabaseSync) {
  let alarm: number | null = null;
  const sql = {
    exec(query: string, ...bindings: unknown[]) {
      const stmt = db.prepare(query);
      const isRead = /^\s*select/i.test(query);
      if (isRead) {
        const rows = stmt.all(...(bindings as never[])) as unknown[];
        return {
          toArray: () => rows,
          one: () => {
            if (rows.length !== 1) throw new Error(`expected exactly one row, got ${rows.length}`);
            return rows[0];
          },
          rowsWritten: 0,
        };
      }
      const result = stmt.run(...(bindings as never[]));
      return { toArray: () => [], one: () => { throw new Error("no rows"); }, rowsWritten: Number(result.changes) };
    },
  };
  const ctx = {
    storage: {
      sql,
      getAlarm: async () => alarm,
      setAlarm: async (t: number) => { alarm = t; },
    },
    blockConcurrencyWhile: async (fn: () => Promise<void>) => { await fn(); },
  };
  return { ctx, getAlarm: () => alarm, clearAlarm: () => { alarm = null; } };
}

const T0 = new Date("2030-01-01T00:00:00Z").getTime();
const JKT = "key-1";
let db: DatabaseSync;
let storage: ReturnType<typeof createStorage>;
let userDo: UserDurableObject;

const newDo = () => new UserDurableObject(storage.ctx as never, {} as never);
/** Like the runtime: an alarm that fires is no longer scheduled while its handler runs. */
const fireAlarm = async () => { storage.clearAlarm(); await userDo.alarm(); };
const advance = (ms: number) => vi.setSystemTime(Date.now() + ms);
let jtiCounter = 0;
const jti = () => `jti-${++jtiCounter}`;

async function login(key = JKT) {
  const result = await userDo.createSession(key, jti(), "phone");
  if (!result.ok) throw new Error("login failed");
  return result;
}

const rowFor = (sid: string) => db.prepare("SELECT * FROM sessions WHERE sid = ?").get(sid) as Record<string, unknown> | undefined;
const sessionCount = () => (db.prepare("SELECT COUNT(*) AS n FROM sessions").get() as { n: number }).n;

beforeEach(() => {
  vi.useFakeTimers({ toFake: ["Date"] }); // only the clock: real timers are needed by crypto
  vi.setSystemTime(T0);
  db = new DatabaseSync(":memory:");
  storage = createStorage(db);
  userDo = newDo();
});

afterEach(() => {
  vi.useRealTimers();
  db.close();
});

describe("UserDurableObject", () => {
  describe("createSession", () => {
    it("creates a session and returns its id and refresh token", async () => {
      const result = await userDo.createSession(JKT, jti(), "phone");

      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect(result.sid).toBeTruthy();
      expect(result.refreshToken).toBeTruthy();

      const row = rowFor(result.sid)!;
      expect(row.jkt).toBe(JKT);
      expect(row.device_label).toBe("phone");
      expect(row.created_at).toBe(T0);
      expect(row.last_seen).toBe(T0);
      expect(row.expires_abs).toBe(T0 + ABSOLUTE_TTL_MS);
      expect(row.prev_refresh_hash).toBeNull();
    });

    it("stores only the hash of the refresh token", async () => {
      const { sid, refreshToken } = await login();
      const row = rowFor(sid)!;

      expect(row.refresh_hash).toBe(await sha256(refreshToken));
      expect(JSON.stringify(row)).not.toContain(refreshToken);
    });

    it("stores a null label when none is given", async () => {
      const result = await userDo.createSession(JKT, jti());
      expect(result.ok && rowFor(result.sid)!.device_label).toBeNull();
    });

    it("rejects a replayed login proof", async () => {
      expect((await userDo.createSession(JKT, "same")).ok).toBe(true);
      expect(await userDo.createSession(JKT, "same")).toEqual({ ok: false, reason: "replay" });
      expect(sessionCount()).toBe(1);
    });

    it("allows the same proof id again once the replay window has passed", async () => {
      await userDo.createSession(JKT, "same");
      advance(JTI_WINDOW_MS + 1);
      expect((await userDo.createSession(JKT, "same")).ok).toBe(true);
    });

    it("creates distinct sessions for repeated logins", async () => {
      const a = await login();
      const b = await login();
      expect(a.sid).not.toBe(b.sid);
      expect(a.refreshToken).not.toBe(b.refreshToken);
    });

    it("schedules the cleanup alarm for when the session goes idle", async () => {
      await login();
      expect(storage.getAlarm()).toBe(T0 + IDLE_TTL_MS);
    });
  });

  describe("refresh", () => {
    it("rotates the token and keeps the previous hash", async () => {
      const { sid, refreshToken } = await login();
      advance(60_000);
      const result = await userDo.refresh(sid, refreshToken, JKT, jti());

      expect(result.ok).toBe(true);
      if (!result.ok) return;
      expect(result.sid).toBe(sid);
      expect(result.refreshToken).not.toBe(refreshToken);

      const row = rowFor(sid)!;
      expect(row.refresh_hash).toBe(await sha256(result.refreshToken));
      expect(row.prev_refresh_hash).toBe(await sha256(refreshToken));
      expect(row.last_seen).toBe(T0 + 60_000);
    });

    it("can be chained: each new token works once", async () => {
      const { sid, refreshToken } = await login();
      const second = await userDo.refresh(sid, refreshToken, JKT, jti());
      if (!second.ok) throw new Error("first refresh failed");
      advance(REFRESH_GRACE_MS + 1000);
      const third = await userDo.refresh(sid, second.refreshToken, JKT, jti());

      expect(third.ok).toBe(true);
    });

    it("rejects an unknown session", async () => {
      expect(await userDo.refresh("nope", "token", JKT, jti())).toEqual({ ok: false, reason: "unknown_session" });
    });

    it("rejects a wrong token without touching the session", async () => {
      const { sid } = await login();
      expect(await userDo.refresh(sid, "wrong", JKT, jti())).toEqual({ ok: false, reason: "invalid_token" });
      expect(rowFor(sid)).toBeDefined();
    });

    it("ends the session when a real token is presented with another key (theft)", async () => {
      const { sid, refreshToken } = await login();
      expect(await userDo.refresh(sid, refreshToken, "other-key", jti())).toEqual({ ok: false, reason: "key_mismatch" });
      expect(rowFor(sid)).toBeUndefined();
    });

    it("also treats the previous token presented with another key as theft", async () => {
      const { sid, refreshToken } = await login();
      await userDo.refresh(sid, refreshToken, JKT, jti());
      expect(await userDo.refresh(sid, refreshToken, "other-key", jti())).toEqual({ ok: false, reason: "key_mismatch" });
      expect(rowFor(sid)).toBeUndefined();
    });

    it("does NOT end the session when a made-up token is presented with another key", async () => {
      const { sid } = await login();
      expect(await userDo.refresh(sid, "made-up", "other-key", jti())).toEqual({ ok: false, reason: "invalid_token" });
      expect(rowFor(sid)).toBeDefined();
    });

    it("rejects a replayed proof id and leaves the token unrotated", async () => {
      const { sid, refreshToken } = await login();
      const proof = jti();
      expect((await userDo.refresh(sid, refreshToken, JKT, proof)).ok).toBe(true);
      const before = rowFor(sid)!.refresh_hash;

      expect(await userDo.refresh(sid, refreshToken, JKT, proof)).toEqual({ ok: false, reason: "replay" });
      expect(rowFor(sid)!.refresh_hash).toBe(before);
    });

    it("expires an idle session and deletes it", async () => {
      const { sid, refreshToken } = await login();
      advance(IDLE_TTL_MS);
      expect(await userDo.refresh(sid, refreshToken, JKT, jti())).toEqual({ ok: false, reason: "expired" });
      expect(rowFor(sid)).toBeUndefined();
    });

    it("keeps a session alive while it is used, but never past the absolute lifetime", async () => {
      let { sid, refreshToken } = await login();
      const step = IDLE_TTL_MS - 1000;
      let elapsed = 0;
      while (elapsed + step < ABSOLUTE_TTL_MS) {
        advance(step);
        elapsed += step;
        const result = await userDo.refresh(sid, refreshToken, JKT, jti());
        if (!result.ok) throw new Error(`refresh failed at ${elapsed}: ${result.reason}`);
        refreshToken = result.refreshToken;
      }
      advance(ABSOLUTE_TTL_MS - elapsed); // reaches expires_abs
      expect(await userDo.refresh(sid, refreshToken, JKT, jti())).toEqual({ ok: false, reason: "expired" });
      expect(rowFor(sid)).toBeUndefined();
    });

    it("tolerates the previous token inside the grace period and rotates again", async () => {
      const { sid, refreshToken: first } = await login();
      const second = await userDo.refresh(sid, first, JKT, jti());
      if (!second.ok) throw new Error("setup failed");

      advance(REFRESH_GRACE_MS - 1000);
      const again = await userDo.refresh(sid, first, JKT, jti());

      expect(again.ok).toBe(true);
      expect(rowFor(sid)).toBeDefined();
    });

    it("treats the previous token after the grace period as theft and ends the session", async () => {
      const { sid, refreshToken: first } = await login();
      const second = await userDo.refresh(sid, first, JKT, jti());
      if (!second.ok) throw new Error("setup failed");

      advance(REFRESH_GRACE_MS + 1000);
      expect(await userDo.refresh(sid, first, JKT, jti())).toEqual({ ok: false, reason: "reuse_detected" });
      expect(rowFor(sid)).toBeUndefined();
      // the legitimate holder of the newest token is logged out too
      expect(await userDo.refresh(sid, second.refreshToken, JKT, jti())).toEqual({ ok: false, reason: "unknown_session" });
    });

    it("does not let one session's proof ids block another session", async () => {
      const a = await login();
      const b = await login();
      const proof = jti();
      expect((await userDo.refresh(a.sid, a.refreshToken, JKT, proof)).ok).toBe(true);
      expect((await userDo.refresh(b.sid, b.refreshToken, JKT, proof)).ok).toBe(true);
    });
  });

  describe("verify", () => {
    it("accepts a live session bound to the key", async () => {
      const { sid } = await login();
      expect(await userDo.verify(sid, JKT)).toEqual({ ok: true });
    });

    it("rejects unknown sessions and other keys", async () => {
      const { sid } = await login();
      expect(await userDo.verify("nope", JKT)).toEqual({ ok: false, reason: "unknown_session" });
      expect(await userDo.verify(sid, "other-key")).toEqual({ ok: false, reason: "key_mismatch" });
      expect(rowFor(sid)).toBeDefined(); // a wrong key alone does not end the session
    });

    it("rejects and deletes an idle session", async () => {
      const { sid } = await login();
      advance(IDLE_TTL_MS);
      expect(await userDo.verify(sid, JKT)).toEqual({ ok: false, reason: "expired" });
      expect(rowFor(sid)).toBeUndefined();
    });

    it("does not count verification as activity", async () => {
      const { sid } = await login();
      advance(IDLE_TTL_MS - 1000);
      await userDo.verify(sid, JKT);
      expect(rowFor(sid)!.last_seen).toBe(T0);
    });

    it("accepts repeated checks when no proof id is given", async () => {
      const { sid } = await login();
      expect((await userDo.verify(sid, JKT)).ok).toBe(true);
      expect((await userDo.verify(sid, JKT)).ok).toBe(true);
    });

    it("enforces single-use proof ids when one is given", async () => {
      const { sid } = await login();
      expect((await userDo.verify(sid, JKT, "p1")).ok).toBe(true);
      expect(await userDo.verify(sid, JKT, "p1")).toEqual({ ok: false, reason: "replay" });
      expect((await userDo.verify(sid, JKT, "p2")).ok).toBe(true);
    });

    it("forgets a proof id after the replay window", async () => {
      const { sid } = await login();
      await userDo.verify(sid, JKT, "p1");
      advance(JTI_WINDOW_MS + 1);
      expect((await userDo.verify(sid, JKT, "p1")).ok).toBe(true);
    });

    it("loses the replay memory when the object is recreated (documented trade-off)", async () => {
      const { sid } = await login();
      await userDo.verify(sid, JKT, "p1");
      userDo = newDo(); // eviction: same storage, fresh memory
      expect((await userDo.verify(sid, JKT, "p1")).ok).toBe(true);
      expect(rowFor(sid)).toBeDefined(); // sessions themselves survive
    });
  });

  describe("revoke / revokeAll", () => {
    it("revokes one session and reports whether it existed", async () => {
      const a = await login();
      const b = await login();

      expect(await userDo.revoke(a.sid)).toBe(true);
      expect(await userDo.revoke(a.sid)).toBe(false);
      expect(await userDo.verify(a.sid, JKT)).toEqual({ ok: false, reason: "unknown_session" });
      expect((await userDo.verify(b.sid, JKT)).ok).toBe(true);
    });

    it("revokes all sessions and clears proof memory", async () => {
      const a = await login();
      await login();
      await userDo.verify(a.sid, JKT, "p1");

      await userDo.revokeAll();

      expect(sessionCount()).toBe(0);
      expect(await userDo.listSessions()).toEqual([]);
      expect(await userDo.verify(a.sid, JKT)).toEqual({ ok: false, reason: "unknown_session" });
    });
  });

  describe("listSessions", () => {
    it("lists sessions most recently used first, without secrets", async () => {
      const a = await login();
      advance(1000);
      const b = await login();
      advance(1000);
      await userDo.refresh(a.sid, a.refreshToken, JKT, jti()); // a is now the most recent

      const list = await userDo.listSessions();

      expect(list.map((s) => s.sid)).toEqual([a.sid, b.sid]);
      expect(list[0]).toEqual({ sid: a.sid, jkt: JKT, deviceLabel: "phone", createdAt: T0, lastSeen: T0 + 2000 });
      expect(JSON.stringify(list)).not.toMatch(/hash/);
    });

    it("is empty for a user with no sessions", async () => {
      expect(await userDo.listSessions()).toEqual([]);
    });
  });

  describe("alarm (cleanup)", () => {
    it("deletes idle and expired sessions and keeps live ones", async () => {
      const old = await login();
      advance(IDLE_TTL_MS - 1000);
      const fresh = await login();
      advance(2000); // old is now idle-expired

      await fireAlarm();

      expect(rowFor(old.sid)).toBeUndefined();
      expect(rowFor(fresh.sid)).toBeDefined();
    });

    it("reschedules itself for the next session to expire", async () => {
      await login();
      advance(IDLE_TTL_MS - 1000);
      const fresh = await login();
      advance(2000);

      await fireAlarm();

      expect(storage.getAlarm()).toBe(Number(rowFor(fresh.sid)!.last_seen) + IDLE_TTL_MS);
    });

    it("does not reschedule when no sessions are left", async () => {
      const { sid } = await login();
      await userDo.revoke(sid);
      advance(IDLE_TTL_MS + 1);

      await fireAlarm();

      expect(storage.getAlarm()).toBeNull();
      expect(sessionCount()).toBe(0);
    });

    it("never pushes an already-scheduled alarm later", async () => {
      await login();
      const first = storage.getAlarm();
      advance(24 * 60 * 60 * 1000);
      await login();
      expect(storage.getAlarm()).toBe(first);
    });
  });

  describe("construction", () => {
    it("keeps existing sessions when the object is recreated", async () => {
      const { sid, refreshToken } = await login();
      userDo = newDo();
      expect((await userDo.refresh(sid, refreshToken, JKT, jti())).ok).toBe(true);
    });
  });
});
