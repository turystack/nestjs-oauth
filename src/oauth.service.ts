import { createHash, createHmac } from 'node:crypto'

import { Inject, Injectable, Optional } from '@nestjs/common'
import {
	AccessTokenService,
	AccessUnauthorizedException,
} from '@turystack/nestjs-access'

import {
	COOKIE_CLIENT_ID,
	type CookieReadable,
	type CookieWritable,
	clearSessionCookies,
	legacyCookieNames,
	readCookie,
	sessionCookieNames,
} from '@/cookies.js'
import {
	DEFAULT_CODE_TIME_TO_LIVE_SECONDS,
	DEFAULT_REFRESH_TIME_TO_LIVE_SECONDS,
	DEFAULT_TRANSACTION_TIME_TO_LIVE_SECONDS,
	LOGIN_HINT_MAX_LENGTH,
	OAUTH_CODE_STORE,
	OAUTH_OPTIONS,
	OAUTH_SESSION_LEDGER,
	REFRESH_TOKEN_SECRET_MIN_LENGTH,
} from '@/oauth.constants.js'
import type {
	OAuthAuthorizationCompletion,
	OAuthAuthorizeRequest,
	OAuthClient,
	OAuthCodeStore,
	OAuthContext,
	OAuthIdentificationStep,
	OAuthOptions,
	OAuthRedirectTransaction,
	OAuthRequestOrigin,
	OAuthSession,
	OAuthSessionLedger,
	OAuthSessionTokens,
	OAuthSessionTransaction,
	OAuthStartedTransaction,
	OAuthTokenRequest,
	OAuthTransaction,
} from '@/oauth.types.js'
import {
	CODE_CHALLENGE_METHOD,
	isValidCodeChallenge,
	randomToken,
	verifyChallenge,
} from '@/pkce.js'

import {
	OAuthInvalidGrantException,
	OAuthInvalidRequestException,
} from '@/exceptions/oauth.exceptions.js'

/**
 * What a revocation is keyed by: a hash of the token's signing input
 * (`header.payload`), never the token itself and never its signature.
 *
 * The signature is decoded leniently — a 32-byte HMAC is 43 base64url
 * characters whose last one carries unused bits — so one token has several
 * spellings that all verify. Hashing the whole string would let a revoked
 * token refresh again under another spelling. The signing input is what the
 * signature covers, so it cannot be respelled and still verify.
 */
function hashToken(token: string): string {
	const [header = '', payload = ''] = token.split('.')

	return createHash('sha256').update(`${header}.${payload}`).digest('hex')
}

/**
 * What a session ledger keys an opaque refresh token by: its SHA-256, hex.
 * The token is opaque, not a JWT, so it has one spelling and the whole
 * string is hashed.
 */
export function hashRefreshToken(token: string): string {
	return createHash('sha256').update(token).digest('hex')
}

/**
 * Sets the derivation apart from anything else its secret signs: the colons
 * are outside base64url, so no input here is ever the signing input of a JWT.
 */
const SUCCESSOR_LABEL = 'turystack:oauth:refresh-token-successor:v1:'

/**
 * The refresh token that replaces an app's: the same one however many times,
 * and on however many processes, the same token is presented.
 */
function successorOf(refreshToken: string, secret: string): string {
	return createHmac('sha256', secret)
		.update(`${SUCCESSOR_LABEL}${refreshToken}`)
		.digest('base64url')
}

const UNKNOWN_ORIGIN: OAuthRequestOrigin = {
	ip_address: null,
	user_agent: null,
}

/**
 * The `exp` of a JWT that already verified, in epoch milliseconds — read, not
 * trusted: the signature was checked before this is asked.
 */
function expiryOf(token: string): number | undefined {
	try {
		const payload = JSON.parse(
			Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'),
		) as {
			exp?: unknown
		}

		return typeof payload.exp === 'number' ? payload.exp * 1000 : undefined
	} catch {
		return undefined
	}
}

/**
 * The authorization server's mechanics: who may start a flow, what a code is
 * worth, and how a code becomes a session.
 *
 * What it deliberately does not know is **who the user is**. Checking a
 * password, verifying a provider's ID token and looking a person up all belong
 * to the product's identity domain. The seam is `completeAuthorization`: the
 * product authenticates however it likes and then says "this transaction
 * belongs to this user", and this service turns that into a code for the
 * browser, or into the session itself for an app that started natively.
 */
@Injectable()
export class OAuthService {
	constructor(
		@Inject(OAUTH_OPTIONS)
		private readonly options: OAuthOptions,
		@Inject(OAUTH_CODE_STORE)
		private readonly oauthCodeStore: OAuthCodeStore,
		// Injected by explicit token rather than by reflected type: a
		// type-only import erases the runtime reference `emitDecoratorMetadata`
		// depends on, and the failure would only appear when the module boots.
		@Inject(AccessTokenService)
		private readonly accessTokenService: AccessTokenService,
		@Optional()
		@Inject(OAUTH_SESSION_LEDGER)
		private readonly oauthSessionLedger: OAuthSessionLedger | null = null,
	) {
		const derivesSuccessors =
			oauthSessionLedger !== null &&
			options.clients.some((client) => client.platform === 'native')
		const secretLength = options.refreshTokenSecret?.length ?? 0

		if (derivesSuccessors && secretLength < REFRESH_TOKEN_SECRET_MIN_LENGTH) {
			throw new Error(
				`[OAuthModule] a native client with a session ledger needs refreshTokenSecret, ${REFRESH_TOKEN_SECRET_MIN_LENGTH} characters or more: it derives the refresh token an app gets back when it repeats a refresh`,
			)
		}
	}

	/**
	 * Validates an authorization request and returns where to send the browser.
	 *
	 * Everything checked here is checked *before* any redirect happens, because
	 * an unvalidated `redirect_uri` is an open redirect and the thing it would
	 * carry is the authorization code.
	 */
	async authorize(request: OAuthAuthorizeRequest): Promise<string> {
		if (request.code_challenge_method !== CODE_CHALLENGE_METHOD) {
			throw new OAuthInvalidRequestException(
				`code_challenge_method must be ${CODE_CHALLENGE_METHOD}`,
			)
		}

		const codeChallengeValid = isValidCodeChallenge(request.code_challenge)

		if (!codeChallengeValid) {
			throw new OAuthInvalidRequestException('code_challenge is malformed')
		}

		if ((request.login_hint?.length ?? 0) > LOGIN_HINT_MAX_LENGTH) {
			throw new OAuthInvalidRequestException(
				`login_hint is longer than ${LOGIN_HINT_MAX_LENGTH} characters`,
			)
		}

		const client = this.findClient(request.client_id)

		const redirectRegistered =
			client.redirectUris?.includes(request.redirect_uri) === true

		if (!redirectRegistered) {
			throw new OAuthInvalidRequestException(
				'redirect_uri is not registered for this client',
			)
		}

		const transaction: OAuthRedirectTransaction = {
			client_id: client.id,
			code_challenge: request.code_challenge,
			expires_at: this.transactionDeadline(),
			flow: 'redirect',
			id: randomToken(),
			redirect_uri: request.redirect_uri,
			...(request.state === undefined
				? {}
				: {
						state: request.state,
					}),
			...(request.scope
				? {
						scopes: request.scope.split(' ').filter(Boolean),
					}
				: {}),
			...(request.login_hint
				? {
						login_hint: request.login_hint,
					}
				: {}),
		}

		await this.oauthCodeStore.saveTransaction(transaction)

		const url = new URL(this.options.signInUrl)
		url.searchParams.set('transaction_id', transaction.id)
		url.searchParams.set('client_id', client.id)

		if (transaction.login_hint) {
			url.searchParams.set('login_hint', transaction.login_hint)
		}

		return url.toString()
	}

	/**
	 * Starts a sign-in on an app's own screens. Only a native client may: a
	 * browser that could start here would be answered with the tokens, and a
	 * script on the page would read them.
	 */
	async startTransaction(clientId: string): Promise<OAuthStartedTransaction> {
		const client = this.findClient(clientId)

		if (client.platform !== 'native') {
			throw new OAuthInvalidRequestException(
				'This client starts its sign-in at authorize',
			)
		}

		const transaction: OAuthSessionTransaction = {
			client_id: client.id,
			expires_at: this.transactionDeadline(),
			flow: 'session',
			id: randomToken(),
		}

		await this.oauthCodeStore.saveTransaction(transaction)

		return {
			expires_at: transaction.expires_at,
			transaction_id: transaction.id,
		}
	}

	/** A sign-in still pending, whichever way it started; read `flow` to tell. */
	async readTransaction(id: string): Promise<OAuthTransaction> {
		const transaction = await this.oauthCodeStore.readTransaction(id)

		if (!transaction) {
			throw this.expiredTransaction()
		}

		return transaction
	}

	/**
	 * The product says who the user is; this ends the sign-in the way it
	 * started: a `redirect` to the client's callback with a code, or, started
	 * natively, the `session` itself.
	 *
	 * The transaction is taken before anything is issued, so one sign-in ends
	 * once: of two completions at the same time the other is refused with
	 * `invalid_grant`.
	 *
	 * `origin` is where the person signs in from, recorded by the session
	 * ledger. A `redirect` ignores it: the code exchange sees its own.
	 *
	 * `userId` and `workspaceId` are argument names, so they stay camelCase —
	 * the same seam `AccessTokenService.issueTokens` draws. The code they are
	 * written into is a stored record and reads `user_id` / `workspace_id`.
	 */
	async completeAuthorization(
		transactionId: string,
		userId: string,
		options?: {
			context?: OAuthContext
			origin?: OAuthRequestOrigin
			workspaceId?: string
		},
	): Promise<OAuthAuthorizationCompletion> {
		const transaction = await this.oauthCodeStore.takeTransaction(transactionId)

		if (!transaction) {
			throw this.expiredTransaction()
		}

		if (transaction.flow === 'session') {
			return {
				...(await this.start({
					client_id: transaction.client_id,
					context: options?.context,
					origin: options?.origin,
					user_id: userId,
					workspace_id: options?.workspaceId,
				})),
				type: 'session',
			}
		}

		const code = randomToken()

		await this.oauthCodeStore.saveCode({
			client_id: transaction.client_id,
			code,
			code_challenge: transaction.code_challenge,
			expires_at:
				Date.now() +
				(this.options.codeTimeToLiveSeconds ??
					DEFAULT_CODE_TIME_TO_LIVE_SECONDS) *
					1000,
			redirect_uri: transaction.redirect_uri,
			user_id: userId,
			...(options?.workspaceId === undefined
				? {}
				: {
						workspace_id: options.workspaceId,
					}),
			...(options?.context === undefined
				? {}
				: {
						context: options.context,
					}),
		})

		const url = new URL(transaction.redirect_uri)
		url.searchParams.set('code', code)

		if (transaction.state !== undefined) {
			url.searchParams.set('state', transaction.state)
		}

		return {
			type: 'redirect',
			url: url.toString(),
		}
	}

	/**
	 * Records who signed in on a transaction that has a step left — choosing
	 * the organization to act for — and answers where that step is: a
	 * `redirect` to the sign-in application's page,
	 * `<signInUrl>/<step>?transaction_id=<id>&client_id=<client>`, or, started
	 * natively, `choose_organization`, which the app shows on its own screen.
	 *
	 * The transaction stays pending: the step completes it with
	 * `completeAuthorization`, reading `user_id` and `context` back from
	 * `readTransaction` — in a browser, under the new id the URL carries — so
	 * the person is never asked to prove themselves twice
	 * and no client field names who they are.
	 */
	async identify(
		transactionId: string,
		userId: string,
		options: {
			context?: OAuthContext
			step: string
		},
	): Promise<OAuthIdentificationStep> {
		const transaction = await this.readTransaction(transactionId)
		const identified = {
			...transaction,
			user_id: userId,
			...(options.context === undefined
				? {}
				: {
						context: options.context,
					}),
		}

		if (identified.flow === 'session') {
			const recorded = await this.oauthCodeStore.updateTransaction(identified)

			if (!recorded) {
				throw this.expiredTransaction()
			}

			return {
				type: 'choose_organization',
			}
		}

		// Whoever opened this transaction knows its id, and may have sent the link
		// to someone else: past the proof it continues under an id only the
		// browser that proved itself is told.
		const taken = await this.oauthCodeStore.takeTransaction(transaction.id)

		if (!taken) {
			throw this.expiredTransaction()
		}

		const continued = {
			...identified,
			id: randomToken(),
		}

		await this.oauthCodeStore.saveTransaction(continued)

		const url = new URL(options.step, this.options.signInUrl)
		url.searchParams.set('transaction_id', continued.id)
		url.searchParams.set('client_id', transaction.client_id)

		return {
			type: 'redirect',
			url: url.toString(),
		}
	}

	/**
	 * The person `identify` recorded on a transaction, with the client asking
	 * and the context of their proof — what a step after the proof reads.
	 * A transaction nobody was identified on is refused like an expired one.
	 */
	async readIdentification(transactionId: string): Promise<{
		client_id: string
		context: OAuthContext
		user_id: string
	}> {
		const transaction = await this.readTransaction(transactionId)

		if (transaction.user_id === undefined) {
			throw this.expiredTransaction()
		}

		return {
			client_id: transaction.client_id,
			context: transaction.context ?? {},
			user_id: transaction.user_id,
		}
	}

	/**
	 * Exchanges a code for a session.
	 *
	 * The code is consumed before anything else is checked, so a wrong verifier
	 * burns the code rather than leaving it available for another guess.
	 */
	async exchangeCode(
		input: OAuthTokenRequest,
		origin: OAuthRequestOrigin = UNKNOWN_ORIGIN,
	): Promise<OAuthSessionTokens> {
		const grant = await this.oauthCodeStore.takeCode(input.code)

		if (!grant) {
			throw new OAuthInvalidGrantException()
		}

		if (
			grant.client_id !== input.client_id ||
			grant.redirect_uri !== input.redirect_uri
		) {
			throw new OAuthInvalidGrantException()
		}

		const challengeVerified = verifyChallenge(
			input.code_verifier,
			grant.code_challenge,
		)

		if (!challengeVerified) {
			throw new OAuthInvalidGrantException()
		}

		return this.start({
			client_id: grant.client_id,
			context: grant.context,
			origin,
			user_id: grant.user_id,
			workspace_id: grant.workspace_id,
		})
	}

	/**
	 * Rotates a refresh token into a new session, for the same user and the
	 * same workspace the token was minted for — a refresh that dropped the
	 * workspace would quietly demote the session to organization-only.
	 */
	async refresh(
		refreshToken: string,
		clientId?: string,
	): Promise<OAuthSession> {
		if (!this.oauthSessionLedger) {
			return this.reissue(refreshToken)
		}

		const native = this.isNative(clientId)

		if (native) {
			return this.rotateNative(this.oauthSessionLedger, refreshToken, clientId)
		}

		const next = randomToken()
		const { outcome, session } = await this.rotate(
			this.oauthSessionLedger,
			refreshToken,
			next,
			clientId,
		)

		// The browser already holds the successor, in the cookie the rotation wrote.
		return outcome === 'replayed'
			? session
			: {
					...session,
					refresh_token: next,
				}
	}

	/**
	 * Rotates the refresh token an app holds. Only a native client's: a web
	 * session's token lives in a cookie, and this answer would hand its
	 * successor to the page. Whatever makes the token unusable answers
	 * `invalid_grant`. With a session ledger, a token repeated before its
	 * successor was used is answered with that same successor.
	 */
	async refreshSession(
		clientId: string,
		refreshToken: string,
	): Promise<OAuthSessionTokens> {
		const native = this.isNative(clientId)

		if (!native) {
			throw new OAuthInvalidGrantException('No such client.')
		}

		if (this.oauthSessionLedger) {
			return this.rotateNative(this.oauthSessionLedger, refreshToken, clientId)
		}

		// Without a ledger the token is a JWT, and `nestjs-access` refuses one that does not verify.
		try {
			return await this.reissue(refreshToken)
		} catch (error) {
			if (error instanceof AccessUnauthorizedException) {
				throw new OAuthInvalidGrantException()
			}

			throw error
		}
	}

	/**
	 * Ends a session on the server: the refresh token stops refreshing.
	 *
	 * The token is a signed JWT nothing stores, so it is remembered as revoked
	 * until its own expiry — after that its signature check refuses it anyway.
	 * Signing out never fails: no token, a token that does not verify and a
	 * token already revoked all leave nothing to revoke, and the caller still
	 * expires the cookies. The access token is not revoked; it lives out its
	 * short lifetime (`AccessModule`'s `accessExpiresIn`) without its cookie.
	 */
	async signOut(
		refreshToken: string | undefined,
		clientId?: string,
	): Promise<void> {
		if (!refreshToken) {
			return
		}

		if (this.oauthSessionLedger) {
			await this.oauthSessionLedger.revoke({
				...(clientId === undefined
					? {}
					: {
							client_id: clientId,
						}),
				refresh_token_hash: hashRefreshToken(refreshToken),
			})

			return
		}

		try {
			await this.accessTokenService.verifyRefreshToken(refreshToken)
		} catch {
			return
		}

		await this.oauthCodeStore.revokeRefreshToken({
			expires_at:
				expiryOf(refreshToken) ??
				Date.now() +
					(this.options.refreshTimeToLiveSeconds ??
						DEFAULT_REFRESH_TIME_TO_LIVE_SECONDS) *
						1000,
			token_hash: hashToken(refreshToken),
		})
	}

	/** A new signed pair for the subject of a refresh token nothing stores. */
	private async reissue(refreshToken: string): Promise<OAuthSessionTokens> {
		const subject =
			await this.accessTokenService.verifyRefreshToken(refreshToken)

		const revoked = await this.oauthCodeStore.isRefreshTokenRevoked(
			hashToken(refreshToken),
		)

		if (revoked) {
			throw new OAuthInvalidGrantException('This session was signed out.')
		}

		return this.issue(subject.user_id, subject.workspace_id)
	}

	/** The session a proved sign-in opens: in the ledger, or as a signed pair without one. */
	private async start(signIn: {
		client_id: string
		context: OAuthContext | undefined
		origin: OAuthRequestOrigin | undefined
		user_id: string
		workspace_id: string | undefined
	}): Promise<OAuthSessionTokens> {
		if (this.oauthSessionLedger) {
			return this.open(this.oauthSessionLedger, {
				...(signIn.origin ?? UNKNOWN_ORIGIN),
				client_id: signIn.client_id,
				context: signIn.context ?? {},
				user_id: signIn.user_id,
			})
		}

		return this.issue(signIn.user_id, signIn.workspace_id)
	}

	/**
	 * A session the ledger records: an opaque refresh token it keeps by hash,
	 * and an access token carrying the `session_id` it answered.
	 */
	private async open(
		ledger: OAuthSessionLedger,
		signIn: Omit<
			Parameters<OAuthSessionLedger['open']>[0],
			'expires_at' | 'refresh_token_hash'
		>,
	): Promise<OAuthSessionTokens> {
		const refreshToken = randomToken()
		const { session_id } = await ledger.open({
			...signIn,
			expires_at: this.refreshDeadline(),
			refresh_token_hash: hashRefreshToken(refreshToken),
		})

		return {
			...(await this.access(signIn.user_id, session_id)),
			refresh_token: refreshToken,
		}
	}

	/**
	 * An app's answer may be lost on the way, and then it holds only the token
	 * it presented: rotated or repeated, it is handed the one successor.
	 */
	private async rotateNative(
		ledger: OAuthSessionLedger,
		refreshToken: string,
		clientId: string | undefined,
	): Promise<OAuthSessionTokens> {
		const next = successorOf(
			refreshToken,
			this.options.refreshTokenSecret as string,
		)
		const { session } = await this.rotate(ledger, refreshToken, next, clientId)

		return {
			...session,
			refresh_token: next,
		}
	}

	/**
	 * A refresh the ledger decides: rotated or replayed, a new access token;
	 * refused, `invalid_grant` — revoking, if the ledger saw a reuse, is its
	 * call.
	 */
	private async rotate(
		ledger: OAuthSessionLedger,
		refreshToken: string,
		next: string,
		clientId: string | undefined,
	): Promise<{
		outcome: 'replayed' | 'rotated'
		session: Pick<OAuthSession, 'access_token' | 'expires_at'>
	}> {
		const decision = await ledger.rotate({
			...(clientId === undefined
				? {}
				: {
						client_id: clientId,
					}),
			expires_at: this.refreshDeadline(),
			next_refresh_token_hash: hashRefreshToken(next),
			refresh_token_hash: hashRefreshToken(refreshToken),
		})
		const otherClient =
			decision.outcome !== 'refused' &&
			clientId !== undefined &&
			decision.client_id !== undefined &&
			decision.client_id !== clientId

		if (otherClient) {
			throw new OAuthInvalidGrantException(
				'This session belongs to another client.',
			)
		}

		if (decision.outcome === 'refused') {
			throw new OAuthInvalidGrantException('This session was signed out.')
		}

		return {
			outcome: decision.outcome,
			session: await this.access(decision.user_id, decision.session_id),
		}
	}

	/**
	 * With cookies per client, the shared pair a browser kept from before is
	 * read by nothing: its refresh token is revoked and both cookies expire,
	 * so no session outlives the switch unseen. Nothing happens without one.
	 */
	async retireLegacy(
		request: CookieReadable,
		response: CookieWritable,
	): Promise<void> {
		const cookie = this.options.cookie ?? {}

		if (cookie.perClient !== true) {
			return
		}

		const legacy = legacyCookieNames(cookie)
		const refresh = readCookie(request, legacy.refresh)
		const holdsLegacy =
			refresh !== undefined || readCookie(request, legacy.access) !== undefined

		if (!holdsLegacy) {
			return
		}

		// Best effort, after the response holds what it must: an unread token that fails to revoke expires on its own.
		clearSessionCookies(response, cookie)

		try {
			await this.signOut(refresh)
		} catch {
			return
		}
	}

	private async access(
		userId: string,
		sessionId: string,
	): Promise<Pick<OAuthSession, 'access_token' | 'expires_at'>> {
		const token = await this.accessTokenService.issueAccessToken(userId, {
			sessionId,
		})

		return {
			access_token: token.access_token,
			expires_at: Date.now() + token.expires_in * 1000,
		}
	}

	private refreshDeadline(): number {
		return (
			Date.now() +
			(this.options.refreshTimeToLiveSeconds ??
				DEFAULT_REFRESH_TIME_TO_LIVE_SECONDS) *
				1000
		)
	}

	private transactionDeadline(): number {
		return (
			Date.now() +
			(this.options.transactionTimeToLiveSeconds ??
				DEFAULT_TRANSACTION_TIME_TO_LIVE_SECONDS) *
				1000
		)
	}

	private expiredTransaction(): OAuthInvalidGrantException {
		return new OAuthInvalidGrantException(
			'This sign-in request expired. Start again from the application.',
		)
	}

	private async issue(
		userId: string,
		workspaceId?: string,
	): Promise<OAuthSessionTokens> {
		const pair = await this.accessTokenService.issueTokens(
			userId,
			workspaceId === undefined
				? undefined
				: {
						workspaceId,
					},
		)

		return {
			access_token: pair.access_token,
			expires_at: Date.now() + pair.expires_in * 1000,
			refresh_token: pair.refresh_token,
		}
	}

	private isNative(clientId: string | undefined): boolean {
		return this.options.clients.some(
			(client) => client.id === clientId && client.platform === 'native',
		)
	}

	private findClient(clientId: string): OAuthClient {
		const client = this.options.clients.find(
			(candidate) => candidate.id === clientId,
		)

		if (!client) {
			throw new OAuthInvalidRequestException('Unknown client_id')
		}

		return client
	}
}

/**
 * Signing out, as a signed-in audience's controller does it.
 *
 * The lib serves no sign-out route: the auth audience only signs people in,
 * and ending a session belongs to each audience a person is signed in to. Its
 * controller hands this the request and the response, and gets both halves of
 * the job — the refresh token revoked on the server, the two cookies expired in
 * the browser — without knowing the cookies' names.
 *
 * Its own provider, apart from `OAuthService`, so an audience's controller
 * depends on ending a session and on nothing of the authorization machinery.
 * It lives in this file rather than its own so the build adds no module: the
 * package's `dist` is linked file by file into the apps that use it.
 */
@Injectable()
export class OAuthSessionService {
	constructor(
		@Inject(OAUTH_OPTIONS)
		private readonly options: OAuthOptions,
		@Inject(OAuthService)
		private readonly oauthService: OAuthService,
	) {}

	/**
	 * Revokes the refresh cookie's token and expires both cookies. Never fails
	 * for a missing, invalid or already revoked token: the browser is signed
	 * out either way.
	 */
	async signOut(
		request: CookieReadable,
		response: CookieWritable,
		clients?: string | readonly string[],
	): Promise<void> {
		const cookie = this.options.cookie ?? {}
		const listed =
			typeof clients === 'string'
				? [
						clients,
					]
				: (clients ?? [])
		const perClient = cookie.perClient === true
		const unnamed = perClient && listed.length === 0
		const unfit =
			perClient && listed.some((client) => !COOKIE_CLIENT_ID.test(client))

		if (unnamed || unfit) {
			throw new OAuthInvalidRequestException(
				'Cookies are per client: a sign-out names the clients it ends, each a cookie name.',
			)
		}

		const named = perClient
			? listed
			: [
					undefined,
				]

		for (const client of named) {
			await this.oauthService.signOut(
				readCookie(request, sessionCookieNames(cookie, client).refresh),
				client,
			)
			clearSessionCookies(response, cookie, client)
		}

		await this.oauthService.retireLegacy(request, response)
	}
}
