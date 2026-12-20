import { DurableObject } from "cloudflare:workers";
import { sha256 } from "../../lib-be/security/conversions";
import { randomToken } from "../../lib-be/security/tokens";
import {
  EMAIL_CODE_COOLDOWN_MS,
  EMAIL_CODE_MAX_ATTEMPTS,
  EMAIL_CODE_MAX_PER_WINDOW,
  EMAIL_CODE_TTL_MS,
  EMAIL_CODE_WINDOW_MS,
  EMAIL_TOKEN_TTL_MS,
} from "../constants";

type EmailCodeState = {
  codeHash?: string;
  codeExpiresAt: number;
  attempts: number;
  tokenHash?: string;
  tokenExpiresAt: number;
  sentAt: number;
  windowStart: number;
  sentInWindow: number;
};

export type RequestCodeResult = { ok: true; code: string } | { ok: false; retryAfterS: number };
export type VerifyCodeResult = { ok: true; token: string } | { ok: false };

const KEY = "state";

/**
 * Proof of ownership of one email address: one instance per address (`getByName(email)`, normalised by the caller).
 * A 6-digit code is issued for the caller to email; the right code is exchanged once for a token, which the caller
 * checks before acting for that address. Only hashes are stored. Sending and guessing are rate limited.
 */
export class EmailCodeDurableObject extends DurableObject<Env> {
  /** A new code, replacing the previous one. Fails while cooling down or after too many codes in the window. */
  async requestCode(): Promise<RequestCodeResult> {
    const code = String(100_000 + (crypto.getRandomValues(new Uint32Array(1))[0]! % 900_000));
    const codeHash = await sha256(code);

    // No `await` between reading and writing the state
    const now = Date.now();
    const state = this.ctx.storage.kv.get<EmailCodeState>(KEY);
    const current = state && now - state.windowStart < EMAIL_CODE_WINDOW_MS ? state : undefined;
    const windowStart = current?.windowStart ?? now;
    const sentInWindow = current?.sentInWindow ?? 0;

    const waitUntil = Math.max(
      state ? state.sentAt + EMAIL_CODE_COOLDOWN_MS : 0,
      sentInWindow >= EMAIL_CODE_MAX_PER_WINDOW ? windowStart + EMAIL_CODE_WINDOW_MS : 0,
    );
    if (waitUntil > now) return { ok: false, retryAfterS: Math.ceil((waitUntil - now) / 1000) };

    this.ctx.storage.kv.put<EmailCodeState>(KEY, {
      // A token already issued stays valid, so a stranger asking for a code cannot cancel it
      tokenHash: state?.tokenHash,
      tokenExpiresAt: state?.tokenExpiresAt ?? 0,
      codeHash,
      codeExpiresAt: now + EMAIL_CODE_TTL_MS,
      attempts: 0,
      sentAt: now,
      windowStart,
      sentInWindow: sentInWindow + 1,
    });
    await this.ctx.storage.setAlarm(Math.max(windowStart + EMAIL_CODE_WINDOW_MS, now + EMAIL_CODE_TTL_MS, state?.tokenExpiresAt ?? 0));
    return { ok: true, code };
  }

  /** Call when the code could not be delivered, so another can be requested at once. */
  async cancelCode(): Promise<void> {
    const state = this.ctx.storage.kv.get<EmailCodeState>(KEY);
    if (!state) return;
    this.ctx.storage.kv.put<EmailCodeState>(KEY, {
      ...state,
      codeHash: undefined,
      sentAt: 0,
      sentInWindow: Math.max(0, state.sentInWindow - 1),
    });
  }

  /** Exchanges the right code for a token. The code stops working after use or after too many wrong guesses. */
  async verifyCode(code: string): Promise<VerifyCodeResult> {
    const token = randomToken();
    const [codeHash, tokenHash] = await Promise.all([sha256(code), sha256(token)]);

    const now = Date.now();
    const state = this.ctx.storage.kv.get<EmailCodeState>(KEY);
    if (!state?.codeHash || state.codeExpiresAt <= now || state.attempts >= EMAIL_CODE_MAX_ATTEMPTS) return { ok: false };

    if (state.codeHash !== codeHash) {
      this.ctx.storage.kv.put<EmailCodeState>(KEY, { ...state, attempts: state.attempts + 1 });
      return { ok: false };
    }

    this.ctx.storage.kv.put<EmailCodeState>(KEY, {
      ...state,
      codeHash: undefined,
      tokenHash,
      tokenExpiresAt: now + EMAIL_TOKEN_TTL_MS,
    });
    await this.ctx.storage.setAlarm(Math.max(state.windowStart + EMAIL_CODE_WINDOW_MS, now + EMAIL_TOKEN_TTL_MS));
    return { ok: true, token };
  }

  /** Whether the token proves ownership of this address. It stays valid until `clear` or expiry. */
  async checkToken(token: string): Promise<boolean> {
    const tokenHash = await sha256(token);
    const state = this.ctx.storage.kv.get<EmailCodeState>(KEY);
    return !!state?.tokenHash && state.tokenExpiresAt > Date.now() && state.tokenHash === tokenHash;
  }

  /** Forgets the address, once the token has been used. */
  async clear(): Promise<void> {
    await this.ctx.storage.deleteAlarm();
    await this.ctx.storage.deleteAll();
  }

  /** Deletes the state once nothing in it matters any more. */
  async alarm(): Promise<void> {
    await this.ctx.storage.deleteAll();
  }
}
