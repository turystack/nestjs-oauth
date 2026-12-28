import { randomBytes } from 'node:crypto'

import { Injectable } from '@nestjs/common'
import { Test } from '@nestjs/testing'
import {
	AccessModule,
	type AccessProfile,
	type AccessProfileResolver,
	AccessTokenService,
} from '@turystack/nestjs-access'
import { beforeEach, describe, expect, it } from 'vitest'

import { writeSessionCookies } from '@/cookies.js'
import { OAUTH_SESSION_LEDGER } from '@/oauth.constants.js'
import { OAuthModule } from '@/oauth.module.js'
import { hashRefreshToken, OAuthService } from '@/oauth.service.js'
import type {
	OAuthAuthorizationCompletion,
	OAuthClient,
	OAuthIdentificationStep,
	OAuthOptions,
	OAuthSessionLedger,
	OAuthSessionOpening,
	OAuthSessionRotation,
	OAuthSessionRotationOutcome,
} from '@/oauth.types.js'
import { deriveChallenge } from '@/pkce.js'

import { OAuthInvalidGrantException } from '@/exceptions/oauth.exceptions.js'
import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

const REDIRECT_URI = 'https://app.example.com/callback'
const SECRET = 'a-secret-long-enough-for-hs256-signing'

const verifier = randomBytes(32).toString('base64url')

/**
 * A ledger that records what it is handed and answers what a test sets: the
 * rules of rotation are the product's, so here they are a decision, not code.
 */
class RecordingLedger implements OAuthSessionLedger {
	readonly opened: OAuthSessionOpening[] = []
	readonly rotations: OAuthSessionRotation[] = []
	readonly revoked: string[] = []
	readonly revocations: {
		client_id?: string
		refresh_token_hash: string
	}[] = []
	failsToRevoke = false
	outcome: OAuthSessionRotationOutcome['outcome'] = 'rotated'
	client: string | undefined = undefined

	async open(session: OAuthSessionOpening) {
		this.opened.push(session)

		return {
			session_id: `session-${this.opened.length}`,
		}
	}

	async rotate(
		rotation: OAuthSessionRotation,
	): Promise<OAuthSessionRotationOutcome> {
		this.rotations.push(rotation)

		return this.outcome === 'refused'
			? {
					outcome: 'refused',
				}
			: {
					...(this.client === undefined
						? {}
						: {
								client_id: this.client,
							}),
					outcome: this.outcome,
					session_id: 'session-1',
					user_id: 'user-1',
				}
	}

	async revoke(revocation: { client_id?: string; refresh_token_hash: string }) {
		if (this.failsToRevoke) {
			throw new Error('the ledger is down')
		}

		this.revoked.push(revocation.refresh_token_hash)
		this.revocations.push(revocation)
	}
}

/** The URL of a sign-in that ends, or goes on, in the browser. */
function urlOf(next: OAuthAuthorizationCompletion | OAuthIdentificationStep) {
	if (next.type !== 'redirect') {
		throw new Error(`expected a redirect, got ${next.type}`)
	}

	return next.url
}

/** The claims of a token the real `AccessTokenService` just signed. */
async function claimsOf(token: string): Promise<Record<string, unknown>> {
	return JSON.parse(
		Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'),
	) as Record<string, unknown>
}

describe('OAuthService with a session ledger', () => {
	let ledger: RecordingLedger
	let service: OAuthService

	beforeEach(() => {
		ledger = new RecordingLedger()
		service = new OAuthService(
			{
				clients: [
					{
						id: 'web',
						redirectUris: [
							REDIRECT_URI,
						],
					},
				],
				refreshTimeToLiveSeconds: 3600,
				signInUrl: 'https://auth.example.com/',
			},
			new MemoryOAuthCodeStore(),
			new AccessTokenService({
				permissions: {},
				secret: SECRET,
			}),
			ledger,
		)
	})

	async function start(): Promise<string> {
		const started = new URL(
			await service.authorize({
				client_id: 'web',
				code_challenge: deriveChallenge(verifier),
				code_challenge_method: 'S256',
				redirect_uri: REDIRECT_URI,
			}),
		)

		return started.searchParams.get('transaction_id') as string
	}

	async function exchange(redirectTo: string) {
		return service.exchangeCode(
			{
				client_id: 'web',
				code: new URL(redirectTo).searchParams.get('code') as string,
				code_verifier: verifier,
				redirect_uri: REDIRECT_URI,
			},
			{
				ip_address: '189.40.12.77',
				user_agent: 'Mozilla/5.0',
			},
		)
	}

	it('hands the ledger the client a refresh is asked for, so it refuses another client before rotating', async () => {
		await service.refresh('a-refresh-token', 'checkout')

		expect(ledger.rotations[0]?.client_id).toBe('checkout')
	})

	it('refuses a session the ledger says another client signed in, and renews its own', async () => {
		ledger.client = 'console'

		await expect(
			service.refresh('a-refresh-token', 'checkout'),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
		await expect(
			service.refresh('a-refresh-token', 'console'),
		).resolves.toMatchObject({
			refresh_token: expect.any(String),
		})
	})

	it('4: hands the ledger the client a sign-out ends, so it revokes only a session of that client', async () => {
		await service.signOut('a-refresh-token', 'checkout')

		expect(ledger.revocations).toEqual([
			{
				client_id: 'checkout',
				refresh_token_hash: hashRefreshToken('a-refresh-token'),
			},
		])
	})

	it('opens a session with the hash of an opaque refresh token, never the token', async () => {
		const session = await exchange(
			urlOf(await service.completeAuthorization(await start(), 'user-1')),
		)
		const [opened] = ledger.opened

		expect(session.refresh_token).toEqual(expect.any(String))
		expect(session.refresh_token?.split('.')).toHaveLength(1)
		expect(opened?.refresh_token_hash).toBe(
			hashRefreshToken(session.refresh_token as string),
		)
		expect(JSON.stringify(opened)).not.toContain(session.refresh_token)
	})

	it('records the client, the origin and the context the sign-in completed with', async () => {
		await exchange(
			urlOf(
				await service.completeAuthorization(await start(), 'user-1', {
					context: {
						method: 'password',
						organization_id: 'org-1',
					},
				}),
			),
		)

		expect(ledger.opened[0]).toMatchObject({
			client_id: 'web',
			context: {
				method: 'password',
				organization_id: 'org-1',
			},
			ip_address: '189.40.12.77',
			user_agent: 'Mozilla/5.0',
			user_id: 'user-1',
		})
	})

	it('moves the refresh deadline by the refresh lifetime', async () => {
		const before = Date.now()

		await exchange(
			urlOf(await service.completeAuthorization(await start(), 'user-1')),
		)

		expect(ledger.opened[0]?.expires_at).toBeGreaterThanOrEqual(
			before + 3_600_000,
		)
	})

	it('mints an access token carrying the session the ledger opened', async () => {
		const session = await exchange(
			urlOf(await service.completeAuthorization(await start(), 'user-1')),
		)

		expect(await claimsOf(session.access_token)).toMatchObject({
			session_id: 'session-1',
			user_id: 'user-1',
		})
	})

	it('rotates on refresh, handing the ledger both hashes', async () => {
		const refreshed = await service.refresh('the-current-token')
		const [rotation] = ledger.rotations

		expect(rotation?.refresh_token_hash).toBe(
			hashRefreshToken('the-current-token'),
		)
		expect(rotation?.next_refresh_token_hash).toBe(
			hashRefreshToken(refreshed.refresh_token as string),
		)
		expect(await claimsOf(refreshed.access_token)).toMatchObject({
			session_id: 'session-1',
		})
	})

	it('draws a web client a random successor, another each time the token is presented', async () => {
		const first = await service.refresh('the-current-token', 'web')
		const second = await service.refresh('the-current-token', 'web')

		expect(first.refresh_token).toEqual(expect.any(String))
		expect(second.refresh_token).not.toBe(first.refresh_token)
	})

	it('answers a replay inside the grace window with an access token alone', async () => {
		ledger.outcome = 'replayed'

		const refreshed = await service.refresh('the-replaced-token')

		expect(refreshed.refresh_token).toBeUndefined()
		expect(await claimsOf(refreshed.access_token)).toMatchObject({
			session_id: 'session-1',
		})
	})

	it('refuses what the ledger refuses with invalid_grant', async () => {
		ledger.outcome = 'refused'

		await expect(service.refresh('anything')).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)
	})

	it('signs out through the ledger, by hash', async () => {
		await service.signOut('the-current-token')

		expect(ledger.revoked).toEqual([
			hashRefreshToken('the-current-token'),
		])
	})

	it('records who signed in on the transaction and sends them to the next step', async () => {
		const transactionId = await start()
		const next = new URL(
			urlOf(
				await service.identify(transactionId, 'user-1', {
					context: {
						method: 'code',
					},
					step: 'organization',
				}),
			),
		)
		const continued = next.searchParams.get('transaction_id') ?? ''
		const transaction = await service.readTransaction(continued)

		expect(`${next.origin}${next.pathname}`).toBe(
			'https://auth.example.com/organization',
		)
		expect(next.searchParams.get('client_id')).toBe('web')
		expect(transaction).toMatchObject({
			context: {
				method: 'code',
			},
			user_id: 'user-1',
		})
		await expect(service.readIdentification(continued)).resolves.toEqual({
			client_id: 'web',
			context: {
				method: 'code',
			},
			user_id: 'user-1',
		})
	})

	it('gives whoever opened the sign-in nothing once someone else proves themselves on it', async () => {
		const transactionId = await start()

		await service.identify(transactionId, 'user-1', {
			step: 'organization',
		})

		await expect(
			service.readIdentification(transactionId),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
		await expect(
			service.completeAuthorization(transactionId, 'user-1'),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
	})

	it('identifies once when two proofs race on one transaction', async () => {
		const transactionId = await start()
		const outcomes = await Promise.allSettled(
			[
				'user-1',
				'user-2',
			].map((userId) =>
				service.identify(transactionId, userId, {
					step: 'organization',
				}),
			),
		)

		expect(
			outcomes.filter((outcome) => outcome.status === 'fulfilled'),
		).toHaveLength(1)
	})

	it('refuses to read who signed in on a transaction nobody signed in on', async () => {
		await expect(
			service.readIdentification(await start()),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
	})
})

describe('retiring the shared pair from before, with a ledger that fails', () => {
	it('5: expires the old cookies first and never fails the request when the revocation does', async () => {
		const ledger = new RecordingLedger()
		const service = new OAuthService(
			{
				clients: [
					{
						id: 'web',
						redirectUris: [
							REDIRECT_URI,
						],
					},
				],
				cookie: {
					perClient: true,
				},
				signInUrl: 'https://auth.example.com/',
			},
			new MemoryOAuthCodeStore(),
			new AccessTokenService({
				permissions: {},
				secret: SECRET,
			}),
			ledger,
		)
		const headers = new Map<string, string | string[]>()

		ledger.failsToRevoke = true

		await expect(
			service.retireLegacy(
				{
					cookies: {
						refresh: 'an-old-refresh-token',
					},
				},
				{
					getHeader: (name: string) => headers.get(name),
					setHeader: (name: string, value: string | string[]) => {
						headers.set(name, value)
					},
				},
			),
		).resolves.toBeUndefined()
		expect(
			(headers.get('Set-Cookie') as string[]).map((cookie) =>
				cookie.slice(0, cookie.indexOf(';')),
			),
		).toEqual([
			'session=',
			'refresh=',
		])
	})
})

describe('writeSessionCookies', () => {
	it('leaves the refresh cookie alone when the session carries no refresh token', () => {
		const written: string[] = []

		writeSessionCookies(
			{
				getHeader: () => undefined,
				setHeader: (_name: string, value: string | string[]) => {
					written.push(...([] as string[]).concat(value))
				},
			},
			{
				access_token: 'access',
				expires_at: Date.now() + 60_000,
			},
			{
				refreshMaxAge: 60,
			},
		)

		expect(written).toHaveLength(1)
		expect(written[0]).toMatch(/^session=/u)
	})
})

@Injectable()
class StubProfileResolver implements AccessProfileResolver {
	resolveProfile(): Promise<AccessProfile | null> {
		return Promise.resolve(null)
	}
}

describe('OAuthModule with sessions', () => {
	const OPTIONS = {
		clients: [],
		signInUrl: 'https://auth.example.com/',
	}

	const NATIVE: OAuthClient[] = [
		{
			id: 'member_app',
			platform: 'native',
		},
	]

	async function boot(
		sessions?: typeof RecordingLedger,
		options: Partial<OAuthOptions> = {},
	) {
		return Test.createTestingModule({
			imports: [
				AccessModule.register({
					permissions: {},
					profileResolver: StubProfileResolver,
					secret: SECRET,
				}),
				OAuthModule.register({
					...OPTIONS,
					...options,
					...(sessions && {
						sessions,
					}),
				}),
			],
		}).compile()
	}

	it('builds the ledger the application named', async () => {
		const moduleRef = await boot(RecordingLedger)

		expect(moduleRef.get(OAUTH_SESSION_LEDGER)).toBeInstanceOf(RecordingLedger)
	})

	it('runs without one, as before', async () => {
		const moduleRef = await boot()

		expect(moduleRef.get(OAUTH_SESSION_LEDGER)).toBeNull()
		expect(moduleRef.get(OAuthService)).toBeInstanceOf(OAuthService)
	})

	it.each([
		undefined,
		'',
		'k'.repeat(31),
	])(
		'refuses to boot a native client on a ledger with the refresh token secret %j',
		async (refreshTokenSecret) => {
			await expect(
				boot(RecordingLedger, {
					clients: NATIVE,
					refreshTokenSecret,
				}),
			).rejects.toThrow(
				'[OAuthModule] a native client with a session ledger needs refreshTokenSecret',
			)
		},
	)

	it('boots with the secret, and without it when no native client meets a ledger', async () => {
		for (const [sessions, options] of [
			[
				RecordingLedger,
				{
					clients: NATIVE,
					refreshTokenSecret: 'k'.repeat(32),
				},
			],
			[
				undefined,
				{
					clients: NATIVE,
				},
			],
			[
				RecordingLedger,
				{},
			],
		] as const) {
			const moduleRef = await boot(sessions, options as Partial<OAuthOptions>)

			expect(moduleRef.get(OAuthService)).toBeInstanceOf(OAuthService)
		}
	})
})
