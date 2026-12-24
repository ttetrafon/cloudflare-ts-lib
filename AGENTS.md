# AGENTS.md: lib-cf

`lib-cf` is a **Cloudflare Workers-specific library** (TypeScript) meant to be reused across projects. It holds code that needs Cloudflare runtime APIs: Durable Objects, SQLite-in-DO storage, the Cache API. Platform-neutral backend code belongs in `lib-be`; shared front/back types belong in `lib`. It is consumed as a **git submodule** (its own `.git`), mounted at `library/lib-cf` in the host project and imported as `library/lib-cf/<path>`.

Because it is shared, a change here affects every project that uses it. Keep it generic.

## Hard rules

1. **Cloudflare-specific, but not project-specific.** Cloudflare imports (`cloudflare:workers`, `DurableObject`, `caches`, `SqlStorage`) are expected here and nowhere else in the shared libraries. Business logic, endpoints, domain tables, hard-coded names and URLs are not. If something would be useless to another Workers project, it belongs in that project.
2. **Nothing that is not Cloudflare-specific.** If code needs no Workers API, move it to `lib-be` (or `lib`) and import it from there. Crypto, token formats, cookies and password hashing live in `lib-be`.
3. **Do not own deployment configuration.** The host owns `wrangler.jsonc`: bindings, `class_name`, migrations (`new_sqlite_classes`), environments and secrets. This library never assumes a binding name. Classes are exported as base classes for the host to subclass and bind (see below).
4. **Use the host's generated types.** `Env`, `DurableObjectState`, `SqlStorage` etc. come from the host's `worker-configuration.d.ts` (`wrangler types`). Do not declare your own `Env`, and do not read specific `env.*` keys here. If a class needs a binding or secret, take it by constructor or method argument, or make the class generic over `Env`.
5. **Keep Durable Objects correct under their concurrency model.** All `await`s (hashing, random generation, fetches) go **before** the synchronous read-modify-write on storage, so a request cannot interleave halfway through an update. Schema setup goes in `ctx.blockConcurrencyWhile`. In-memory state is lost on eviction, so anything that must survive goes in storage, and in-memory state may only be a best-effort optimisation, with the trade-off documented.
6. **Security conservatism carries over from `lib-be`.** Return typed result objects (`{ ok: false, reason }`) for expected failures instead of throwing. Never log tokens, secrets, hashes or full cookie/header values. Store only hashes of refresh secrets.
7. **Do not break the public surface casually.** Exported class names, public (RPC) method signatures and result shapes, and the SQLite schema are contracts with every host and with data already stored in production Durable Objects. Treat changes as breaking and flag them. Schema changes need an explicit migration path for existing objects.

## Sibling libraries

`lib-cf` is used together with `lib-be` and `lib`. Importing from `library/lib-be/...` and `library/lib/...` (constants, `sha256`, `randomToken`, `uuidv4`, auth result types) is **intentional**. Keep the dependency one-way: `lib-cf` may import `lib-be` and `lib`; neither may import `lib-cf`. Within this library, use relative imports (`../types/security`), not `library/lib-cf/...`.

## Layout

```
cache.ts                 Cache API helpers: cacheRequestData, invalidateCache
constants.ts             Cloudflare-side constants (CACHE_TTL_SECONDS)
model/
  UserDurableObject.ts   per-user session store (DPoP + rotating refresh tokens), SQLite-backed
  UserDurableObject.test.ts          Node unit tests (node:sqlite-backed fake storage, controllable clock)
  UserDurableObject.workers.test.ts  workerd tests (real SqlStorage, RPC, alarms, eviction, concurrency)
  EmailCodeDurableObject.ts            per-address email verification codes and tokens
  EmailCodeDurableObject.workers.test.ts  workerd test of it
types/
  security.ts            SessionRow (the sessions table row)
test/
  worker.ts, wrangler.jsonc   test-only Worker + Durable Object binding for the workerd tests (not a deployment config)
vitest.workers.config.ts      Vitest project for `*.workers.test.ts` (`@cloudflare/vitest-plugin`)
```

There is no barrel file; import modules by path.

## Modules

### `model/UserDurableObject.ts`

Base class `UserDurableObject extends DurableObject<Env>`: one instance per user, addressed with `idFromName(String(userId))`. It stores the user's sessions in the DO's SQLite and is called over RPC from the Worker. It is the storage and policy half of the DPoP + refresh-token mode described in `lib-be/AGENTS.md` (`lib-be` supplies the primitives; this class applies the policy):

| Method | Purpose |
| --- | --- |
| `createSession(jkt, jti, deviceLabel?)` | New session after a successful password check; rejects a replayed login proof; returns `sid` + refresh token |
| `refresh(sid, token, jkt, jti)` | Rotates the refresh token. Handles a key mismatch (theft), expiry, `jti` replay, a short grace period for the previous token, and reuse detection |
| `verify(sid, jkt, jti?)` | Checks the session is alive and bound to the key; a `jti` also enforces single-use proofs |
| `revoke(sid)` / `revokeAll()` | Log out one session or all of them |
| `listSessions()` | Sessions for display (no hashes) |
| `alarm()` | Deletes idle or expired sessions and reschedules itself |

Rules specific to this class:
- Only **hashes** of refresh tokens are stored (`refresh_hash`, `prev_refresh_hash`), never the token.
- Lifetimes come from `lib-be/constants` (`ABSOLUTE_TTL_MS`, `IDLE_TTL_MS`, `REFRESH_GRACE_MS`, `JTI_WINDOW_MS`). Do not duplicate them here.
- The `jti` replay set is in memory on purpose (lost on eviction, which only opens a short replay window). Do not move it to storage without weighing the write cost on every request.
- Public methods are RPC entry points: arguments and results must be structured-cloneable plain data.
- The table is created with `CREATE TABLE IF NOT EXISTS` in the constructor. A schema change therefore needs explicit `ALTER`/versioning logic, because existing objects will not re-create the table.

**Host usage:** the host subclasses it and binds the subclass (`class SiUserDurableObject extends UserDurableObject {}`), exports it from the Worker entry, and declares it in `wrangler.jsonc` under `durable_objects.bindings` and `migrations` (`new_sqlite_classes`). Add project-specific behaviour in the subclass, not in this library.

### `model/EmailCodeDurableObject.ts`

Base class `EmailCodeDurableObject extends DurableObject<Env>`: one instance per email address (`getByName(email)`, normalised by the host). `requestCode()` returns a 6-digit code for the host to email (`cancelCode()` if delivery fails), `verifyCode(code)` exchanges it for a token, `checkToken(token)` checks that token and `clear()` forgets the address. Only hashes are stored; cooldown, per-window, attempt and lifetime limits are in `constants.ts`. The host subclasses and binds it like `UserDurableObject`.

### `cache.ts`

Thin helpers over `caches.default`. `cacheRequestData(request, data, ttl?)` stores a JSON string response keyed by a `Request`; `invalidateCache(request)` deletes it and logs, rather than throws, on failure. Notes: the default Cache is per data centre, not global; entries are best effort and may disappear at any time; Cloudflare documents that the Cache API does not work on `*.workers.dev` domains, so check the current docs before relying on it.

## Conventions

- TypeScript, ESM, strict mode. Named exports only; no default exports.
- Constants live in `constants.ts`, in alphabetical order, with a short comment giving the unit and meaning (`_S`, `_MS`).
- Public methods and functions get a brief JSDoc saying what they return on failure and what the caller still has to check.
- Dependencies are minimal. This library declares none of its own; the host owns `package.json`. Do not add one without discussing it.
- Tests use Vitest and sit beside the module. There are two kinds, run as two Vitest projects from the host (`pnpm test` in `service/`; the host's `vitest.config.ts` lists `library/lib-cf/vitest.workers.config.ts` under `projects`):
  - `<module>.test.ts` runs in **Node**. Durable Object tests mock `cloudflare:workers` (base class only) and back `ctx.storage.sql` with `node:sqlite`, so the real SQL executes. Only the clock is faked (`vi.useFakeTimers({ toFake: ['Date'] })`); crypto needs real timers. Use this for policy logic that needs time travel (expiry, grace periods).
  - `<module>.workers.test.ts` runs in **workerd** through `@cloudflare/vitest-plugin` against `test/worker.ts`. Use this for what only the real runtime can show: RPC round-trips, real storage, alarms (`runDurableObjectAlarm`), eviction (`evictDurableObject`), concurrency. Do not fake the clock here; age data by editing rows through `runInDurableObject`. Use `newUniqueId()` per test for isolation. The tests rely on the host's generated `Env` (binding name `USER_DO`). A test for a class that a host may not use is skipped unless the host's `wrangler.json(c)` declares its binding (see `EmailCodeDurableObject.workers.test.ts`).

## Known debt (do not copy these patterns; fix when touching them)

- The workerd tests may not run on Windows: the plugin's own fixtures skip disk-backed SQLite Durable Object tests there (workerd SQLite VFS bug, `cloudflare/workerd#6110`). If they fail with `SQLITE_CANTOPEN` locally, run them in WSL or CI.
- `cache.ts` has no tests and is not used by the host yet. Add tests when it is first used (the Cache API itself cannot be exercised in Node).
- `lib-cf/README.md` is a stub with an outdated install path.

## Rules for agents

- **Ignore commented-out code.** Never delete, restore, "clean up" or flag it as debt. It is there for a reason the author has not written down. Leave it exactly as it is.
- **Keep this file current.** After working in this library, or in a project that uses it, update this AGENTS.md if you learned something it gets wrong or lacks: a changed layout, a new module or rule, a usage pattern, a resolved or newly found piece of debt. Keep the update small and factual, and do not add project-specific details.

## Working in this repo

- This folder is its own git repository (a submodule). Commit here first, then update the submodule pointer in the host project. Do not commit host-project changes from inside this repo.
- Before adding anything, ask: "does this need a Cloudflare API, and would another Workers project want it?" If it needs no Cloudflare API, put it in `lib-be`. If only one project wants it, put it in that project.
- When you change behaviour, update the tests, and update this file if the layout or rules change.
