export const CACHE_TTL_SECONDS = 172800; // 48 hours

/** Minimum time between two email codes for one address, in milliseconds */
export const EMAIL_CODE_COOLDOWN_MS = 60_000;
/** Wrong guesses after which an email code stops working */
export const EMAIL_CODE_MAX_ATTEMPTS = 5;
/** Email codes one address can get per window */
export const EMAIL_CODE_MAX_PER_WINDOW = 5;
/** Lifetime of an email code, in milliseconds */
export const EMAIL_CODE_TTL_MS = 6 * 60_000;
/** Length of the email code rate limit window, in milliseconds */
export const EMAIL_CODE_WINDOW_MS = 60 * 60_000;
/** Lifetime of the token proving a verified email, in milliseconds */
export const EMAIL_TOKEN_TTL_MS = 30 * 60_000;
