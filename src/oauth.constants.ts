export const OAUTH_OPTIONS = Symbol('OAUTH_OPTIONS')
export const OAUTH_CODE_STORE = Symbol('OAUTH_CODE_STORE')
export const OAUTH_SESSION_LEDGER = Symbol('OAUTH_SESSION_LEDGER')

/** Seconds an authorization code stays usable, when nothing else is set. */
export const DEFAULT_CODE_TIME_TO_LIVE_SECONDS = 60

/** Seconds an unfinished authorization stays usable, when nothing else is set. */
export const DEFAULT_TRANSACTION_TIME_TO_LIVE_SECONDS = 600

/** Seconds the refresh cookie lives, when nothing else is set. */
export const DEFAULT_REFRESH_TIME_TO_LIVE_SECONDS = 604800

/** The shortest `refreshTokenSecret` accepted: 256 bits, as HS256 asks of its key. */
export const REFRESH_TOKEN_SECRET_MIN_LENGTH = 32

export const DEFAULT_ACCESS_COOKIE = 'session'
export const DEFAULT_REFRESH_COOKIE = 'refresh'

/**
 * The longest `login_hint` a transaction keeps. It is stored, so it is
 * bounded: a client's hint is a short token, never a document.
 */
export const LOGIN_HINT_MAX_LENGTH = 2048
