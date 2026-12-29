import type { ModuleMetadata, Type } from '@nestjs/common'

/**
 * A browser application. It holds no secret: anything shipped to the page is
 * readable, so a secret there proves nothing. What protects the exchange is
 * PKCE plus an exact-match `redirectUris` list, which is why both are required
 * rather than optional.
 */
export type OAuthWebClient = {
	id: string
	/** Default `web`. */
	platform?: 'web'
	/** Exact absolute URLs. A prefix or wildcard match is an open redirect. */
	redirectUris: string[]
	scopes?: string[]
}

/**
 * An installed app. It signs in on its own screens: starts at
 * `POST /auth/transactions`, is answered with the tokens and keeps them in the
 * device's secure storage. With `redirectUris` it may start at `/authorize`
 * too, and then it is held to PKCE like a web client.
 */
export type OAuthNativeClient = {
	id: string
	platform: 'native'
	/** Exact absolute URLs, private-use schemes included. */
	redirectUris?: string[]
	scopes?: string[]
}

/** One registered client — an application allowed to start a sign-in. */
export type OAuthClient = OAuthNativeClient | OAuthWebClient

export type OAuthCookieOptions = {
	/** Cookie carrying the access token. Default `session`. */
	accessName?: string
	/** Cookie carrying the refresh token. Default `refresh`. */
	refreshName?: string
	domain?: string
	/** Default `/`. */
	path?: string
	/** Default `lax` — enough for a top-level redirect back from the login app. */
	sameSite?: 'lax' | 'none' | 'strict'
	/** Default `true`. Set false only for plain-HTTP local development. */
	secure?: boolean
	/**
	 * One pair of cookies per client: `session_<client>` and
	 * `refresh_<client>`. Two apps of one API share its host, so with a single
	 * pair signing in to one overwrites the other's session. The token exchange
	 * writes the pair of the client it exchanges for, `POST refresh` renews the
	 * pair of the `client_id` it is asked for, and a sign-out clears only its
	 * client's. Default `false`.
	 */
	perClient?: boolean
}

export type OAuthOptions = {
	clients: OAuthClient[]
	/**
	 * Absolute URL of the login application. `/authorize` validates the request
	 * and then sends the browser here with the transaction id.
	 */
	signInUrl: string
	/** Seconds an authorization code stays usable. Default 60. */
	codeTimeToLiveSeconds?: number
	/** Seconds an unfinished authorization stays usable. Default 600. */
	transactionTimeToLiveSeconds?: number
	/**
	 * Seconds the refresh cookie lives. Default 604800 (7 days), matching
	 * `AccessModule`'s own `refreshExpiresIn` default — set both together, or the
	 * browser drops a token the API would still have accepted.
	 */
	refreshTimeToLiveSeconds?: number
	/**
	 * What derives an app's next refresh token from the one it presents
	 * (HMAC-SHA-256 under a label of its own), so a refresh repeated because
	 * its answer was lost is answered with the same token. 32 characters or
	 * more, the same on every process; required, at boot, with a native client
	 * and a session ledger. It may be `AccessModule`'s `secret`.
	 */
	refreshTokenSecret?: string
	cookie?: OAuthCookieOptions
	/**
	 * Lets a browser go on with a sign-in an app started. Default `false`: a
	 * request with an `Origin` that names an app's `transaction_id` is refused
	 * as `oauth.invalid_grant`, on every route, or a link to the sign-in page
	 * would hand its victim's session to whoever started the transaction.
	 */
	allowNativeTransactionInBrowser?: boolean
}

export type OAuthModuleOptions = OAuthOptions & {
	/**
	 * Replaces the in-memory store. Required for more than one API process:
	 * `PostgresqlOAuthCodeStore` (`@turystack/nestjs-oauth/postgresql`), on
	 * the project's database, or `RedisOAuthCodeStore`
	 * (`@turystack/nestjs-oauth/redis`), on the Redis `CacheModule` connects
	 * to.
	 */
	store?: Type<OAuthCodeStore>
	/**
	 * The product's session ledger. With one, a refresh token is an opaque
	 * value the ledger keeps by hash — opened at the code exchange, rotated on
	 * every refresh, revoked at sign-out — and the access token carries the
	 * ledger's `session_id`. Without one, the refresh token is the signed JWT
	 * `AccessTokenService` mints and a sign-out is remembered by the store.
	 */
	sessions?: Type<OAuthSessionLedger>
	imports?: ModuleMetadata['imports']
}

export type OAuthModuleFactoryOptions = Omit<OAuthModuleOptions, 'imports'>

type OAuthPendingTransaction = {
	id: string
	client_id: string
	/**
	 * Who already proved their identity on this transaction, while a further
	 * step of the sign-in (choosing an organization) is still to come.
	 */
	user_id?: string
	/** What the product recorded about that proof, carried to the session. */
	context?: OAuthContext
	/** Epoch milliseconds. */
	expires_at: number
}

/** Started at `/authorize`: ends by sending the browser to the callback with a code. */
export type OAuthRedirectTransaction = OAuthPendingTransaction & {
	flow: 'redirect'
	redirect_uri: string
	code_challenge: string
	state?: string
	scopes?: string[]
	/**
	 * What the client said about the sign-in it starts (OpenID Connect's
	 * `login_hint`), kept on the server for the sign-in application to read
	 * back. Opaque to this lib — stored and handed back, never read.
	 */
	login_hint?: string
}

/** Started at `POST /auth/transactions`: ends by answering the session's tokens. */
export type OAuthSessionTransaction = OAuthPendingTransaction & {
	flow: 'session'
}

/**
 * A sign-in that has started and is waiting for the user to prove who they
 * are. `flow` is written when it starts and decides how it ends: not the
 * client's platform, since a native client may start at `/authorize` too.
 *
 * A stored record, so its keys are the model's snake_case — the spelling a
 * shared store writes to its table or hash, and the one the OAuth parameters
 * already use on the wire (`client_id`, `redirect_uri`, `code_challenge`).
 */
export type OAuthTransaction =
	| OAuthRedirectTransaction
	| OAuthSessionTransaction

/**
 * What the product says about a sign-in, carried from the authorization to
 * the session the code opens: how the person proved themselves, which scope
 * they chose. Opaque to this lib — it stores and hands back, never reads.
 */
export type OAuthContext = Record<string, string | null>

/** An authorization the user completed, waiting to be exchanged for a session. */
export type OAuthAuthorizationCode = {
	code: string
	client_id: string
	redirect_uri: string
	code_challenge: string
	user_id: string
	workspace_id?: string
	context?: OAuthContext
	/** Epoch milliseconds. */
	expires_at: number
}

/**
 * A refresh token that was signed out before it expired.
 *
 * The token is a signed JWT the API never stores, so revoking it means
 * remembering it until the instant it would have stopped working anyway —
 * after `expires_at` its own signature check refuses it, and the record can go.
 * Only a SHA-256 of the token is kept: a store that leaked would otherwise hand
 * out live credentials.
 */
export type OAuthRevokedRefreshToken = {
	token_hash: string
	/** Epoch milliseconds — the token's own expiry. */
	expires_at: number
}

/**
 * Where transactions, codes and signed-out refresh tokens live between
 * requests.
 *
 * The default implementation keeps them in memory, which is correct for one
 * process and wrong for two: a code issued by one instance cannot be redeemed
 * by another, and a token signed out on one instance still refreshes on the
 * other. Any deployment with more than one API process passes a shared store:
 * `PostgresqlOAuthCodeStore` or `RedisOAuthCodeStore`.
 */
export interface OAuthCodeStore {
	saveTransaction(transaction: OAuthTransaction): Promise<void>
	/** Reads without consuming — the user may reload the login screen. */
	readTransaction(id: string): Promise<OAuthTransaction | null>
	/**
	 * Overwrites a transaction still pending. False, writing nothing, when it
	 * was taken meanwhile: a plain save would bring a spent transaction back.
	 */
	updateTransaction(transaction: OAuthTransaction): Promise<boolean>
	/**
	 * Consumes, atomically: of two completions at once exactly one gets the
	 * transaction, and the other finds nothing.
	 */
	takeTransaction(id: string): Promise<OAuthTransaction | null>
	saveCode(code: OAuthAuthorizationCode): Promise<void>
	/** Consumes: a code answers once, and a replay finds nothing. */
	takeCode(code: string): Promise<OAuthAuthorizationCode | null>
	/** Idempotent: revoking a revoked token changes nothing. */
	revokeRefreshToken(revocation: OAuthRevokedRefreshToken): Promise<void>
	/** True until the revoked token's own expiry, then forgotten. */
	isRefreshTokenRevoked(token_hash: string): Promise<boolean>
}

/** The `/authorize` query, carried with the names RFC 6749 and RFC 7636 give it. */
export type OAuthAuthorizeRequest = {
	client_id: string
	redirect_uri: string
	code_challenge: string
	code_challenge_method: string
	state?: string
	scope?: string
	/** Opaque to this lib: kept on the transaction, handed to the sign-in application. */
	login_hint?: string
}

/** The `/token` body: a code, the verifier for its challenge, and who redeems it. */
export type OAuthTokenRequest = {
	client_id: string
	code: string
	code_verifier: string
	redirect_uri: string
}

/**
 * A session as `AccessTokenService` minted it, with the lifetime turned into an
 * instant. The token keys are `TokenPair`'s, which are already RFC 6749's.
 */
export type OAuthSession = {
	access_token: string
	/**
	 * Absent when a session ledger answered a browser `replayed`: it keeps the
	 * refresh cookie it already holds.
	 */
	refresh_token?: string
	/** Epoch milliseconds the access token stops being valid. */
	expires_at: number
}

/** A session with both tokens: what an app is answered, having no cookie to fall back on. */
export type OAuthSessionTokens = Required<OAuthSession>

/**
 * How a completed sign-in ends, decided by how its transaction started:
 * `redirect` to the client's callback with a code, or `session`, the tokens
 * themselves.
 */
export type OAuthAuthorizationCompletion =
	| {
			type: 'redirect'
			url: string
	  }
	| (OAuthSessionTokens & {
			type: 'session'
	  })

/**
 * Where an identified person goes to finish the sign-in: `redirect` to the
 * sign-in application's page for the step, or `choose_organization`, the
 * step an app shows on its own screen.
 */
export type OAuthIdentificationStep =
	| {
			type: 'choose_organization'
	  }
	| {
			type: 'redirect'
			url: string
	  }

/** What `OAuthService.startTransaction` answers: the pending sign-in an app carries to each step. */
export type OAuthStartedTransaction = {
	transaction_id: string
	/** Epoch milliseconds. */
	expires_at: number
}

/** Where a request came from, as the token endpoint saw it. */
export type OAuthRequestOrigin = {
	ip_address: string | null
	user_agent: string | null
}

/** A sign-in the ledger records: at the code exchange, or when a native one completes. */
export type OAuthSessionOpening = OAuthRequestOrigin & {
	client_id: string
	context: OAuthContext
	/** Epoch milliseconds the refresh token stops refreshing. */
	expires_at: number
	/** SHA-256 hex of the refresh token; the token itself is never handed over. */
	refresh_token_hash: string
	user_id: string
}

/** A refresh: the token presented and the one that replaces it, both hashed. */
export type OAuthSessionRotation = {
	/**
	 * The client the refresh was asked for: always for a native client, and
	 * with cookies per client for a web one. A ledger refuses a session signed
	 * in through another client, before rotating it.
	 */
	client_id?: string
	/** Epoch milliseconds the next refresh token stops refreshing. */
	expires_at: number
	/**
	 * Random for a web client. For a native one it is derived from the token
	 * presented: a repetition carries the hash the first refresh carried.
	 */
	next_refresh_token_hash: string
	refresh_token_hash: string
}

/**
 * What the ledger decided about a refresh: `rotated`, the next token now
 * refreshes; `replayed`, the token presented was the one the current token
 * replaced, and nothing was written; `refused`, nothing refreshes.
 *
 * Replayed, a browser is answered with an access token alone, its cookie jar
 * having received the current token from the answer that won. An app may have
 * lost that answer, so it is handed the current token again.
 */
export type OAuthSessionRotationOutcome =
	| {
			outcome: 'refused'
	  }
	| {
			/** The client the session was signed in through, when the ledger keeps it. */
			client_id?: string
			outcome: 'replayed' | 'rotated'
			session_id: string
			user_id: string
	  }

/**
 * The product's record of sign-ins, one per session opened (`sessions` of
 * `OAuthModule.register`). The rules — how long a replaced token is still
 * answered, when a replay revokes, what a revoked session refuses — are the
 * product's; this lib hands over hashes and acts on the outcome.
 */
export interface OAuthSessionLedger {
	open(session: OAuthSessionOpening): Promise<{
		session_id: string
	}>
	/**
	 * With `client_id`, a session signed in through another client is
	 * refused before anything is written — the service checks the answer too,
	 * but only a refusal before the write keeps the owner's token alive. A
	 * replaced token presented again is reuse whatever the client, and the
	 * ledger acts on it as it does for its own.
	 *
	 * For a native client's session, `replayed` hands the app the token behind
	 * `next_refresh_token_hash`: answer it only when that is the hash the
	 * session already refreshes with, and write nothing — neither hash, nor a
	 * deadline moved by `expires_at`. Any other hash means the secret changed
	 * in between, and that token would refresh nothing: answer `refused`.
	 */
	rotate(rotation: OAuthSessionRotation): Promise<OAuthSessionRotationOutcome>
	/** Idempotent: a token that names no live session changes nothing. */
	/**
	 * With `client_id`, only a session of that client is revoked: a sign-out
	 * from one app never ends another app's session through a token it holds.
	 */
	revoke(revocation: {
		client_id?: string
		refresh_token_hash: string
	}): Promise<void>
}
