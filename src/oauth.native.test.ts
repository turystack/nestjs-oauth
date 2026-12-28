import { createHmac, randomBytes } from 'node:crypto'

import { AccessTokenService } from '@turystack/nestjs-access'
import { beforeEach, describe, expect, it } from 'vitest'

import { OAuthController } from '@/oauth.controller.js'
import { hashRefreshToken, OAuthService } from '@/oauth.service.js'
import type {
	OAuthOptions,
	OAuthSessionLedger,
	OAuthSessionOpening,
	OAuthSessionRotation,
	OAuthSessionRotationOutcome,
	OAuthSessionTokens,
} from '@/oauth.types.js'
import { deriveChallenge } from '@/pkce.js'

import { nextActionResponseSchema } from '@/contract/index.js'
import {
	OAuthInvalidGrantException,
	OAuthInvalidRequestException,
} from '@/exceptions/oauth.exceptions.js'
import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

const WEB_CALLBACK = 'https://console.example.com/callback'
const APP_CALLBACK = 'br.com.acme.partner:/callback'
const ORIGIN = {
	ip_address: '189.40.12.77',
	user_agent: 'AcmeMember/1.0 (iPhone)',
}
const EXPIRED =
	'This sign-in request expired. Start again from the application.'

const SECRET = 'a-secret-long-enough-for-hs256-signing'

const verifier = randomBytes(32).toString('base64url')

const OPTIONS: OAuthOptions = {
	clients: [
		{
			id: 'console',
			redirectUris: [
				WEB_CALLBACK,
			],
		},
		{
			id: 'member_app',
			platform: 'native',
		},
		{
			id: 'partner_app',
			platform: 'native',
			redirectUris: [
				APP_CALLBACK,
			],
		},
	],
	cookie: {
		perClient: true,
	},
	refreshTokenSecret: SECRET,
	signInUrl: 'https://auth.example.com/',
}

type MemorySession = {
	client_id: string
	current: string
	previous?: string
	session_id: string
	user_id: string
}

/**
 * A ledger that keeps each session's current and replaced token by hash, and
 * refuses another client's. The replaced one is a replay while the current is
 * the successor the refresh would hand over.
 */
class MemoryLedger implements OAuthSessionLedger {
	readonly opened: OAuthSessionOpening[] = []
	readonly rotations: OAuthSessionRotation[] = []
	private sessions: MemorySession[] = []

	async open(session: OAuthSessionOpening) {
		const session_id = `session-${this.opened.push(session)}`

		this.sessions.push({
			client_id: session.client_id,
			current: session.refresh_token_hash,
			session_id,
			user_id: session.user_id,
		})

		return {
			session_id,
		}
	}

	async rotate(
		rotation: OAuthSessionRotation,
	): Promise<OAuthSessionRotationOutcome> {
		this.rotations.push(rotation)

		const presented = rotation.refresh_token_hash
		const session = this.sessions.find(
			({ client_id, current, previous }) =>
				client_id === rotation.client_id &&
				(current === presented || previous === presented),
		)
		const answer = session && {
			client_id: session.client_id,
			session_id: session.session_id,
			user_id: session.user_id,
		}

		if (session?.current === presented) {
			session.previous = presented
			session.current = rotation.next_refresh_token_hash

			return {
				...answer!,
				outcome: 'rotated',
			}
		}

		return answer && session?.current === rotation.next_refresh_token_hash
			? {
					...answer,
					outcome: 'replayed',
				}
			: {
					outcome: 'refused',
				}
	}

	async revoke(revocation: { refresh_token_hash: string }) {
		this.sessions = this.sessions.filter(
			({ current }) => current !== revocation.refresh_token_hash,
		)
	}
}

function createResponse() {
	const headers = new Map<string, string | string[]>()
	const response = {
		getHeader: (name: string) => headers.get(name),
		headers,
		redirect: () => undefined,
		send: () => undefined,
		setHeader: (name: string, value: string | string[]) => {
			headers.set(name, value)
		},
		status: () => response,
	}

	return response
}

const claimsOf = (token: string) =>
	JSON.parse(
		Buffer.from(token.split('.')[1] ?? '', 'base64url').toString('utf8'),
	) as Record<string, unknown>

describe('native sign-in', () => {
	let ledger: MemoryLedger
	let store: MemoryOAuthCodeStore
	let tokens: AccessTokenService
	let service: OAuthService
	let controller: OAuthController

	beforeEach(() => {
		ledger = new MemoryLedger()
		store = new MemoryOAuthCodeStore()
		tokens = new AccessTokenService({
			permissions: {},
			secret: SECRET,
		})
		service = new OAuthService(OPTIONS, store, tokens, ledger)
		controller = new OAuthController(OPTIONS, service)
	})

	async function start(client_id = 'member_app') {
		const { transaction_id } = await controller.createTransaction({
			client_id,
		})

		return transaction_id
	}

	async function authorize(client_id: string, redirect_uri: string) {
		const target = new URL(
			await service.authorize({
				client_id,
				code_challenge: deriveChallenge(verifier),
				code_challenge_method: 'S256',
				redirect_uri,
			}),
		)

		return target.searchParams.get('transaction_id') as string
	}

	async function signIn(client_id?: string): Promise<OAuthSessionTokens> {
		const completion = await service.completeAuthorization(
			await start(client_id),
			'user-1',
			{
				origin: ORIGIN,
			},
		)

		if (completion.type !== 'session') {
			throw new Error('a native sign-in ends in a session')
		}

		return completion
	}

	describe('POST transactions', () => {
		it('starts a transaction for a native client, with no callback and no challenge on it', async () => {
			const before = Date.now()
			const started = await controller.createTransaction({
				client_id: 'member_app',
			})

			expect(Object.keys(started).sort()).toEqual([
				'expires_at',
				'transaction_id',
			])
			expect(started.expires_at).toBeGreaterThanOrEqual(before + 600_000)
			expect(await service.readTransaction(started.transaction_id)).toEqual({
				client_id: 'member_app',
				expires_at: started.expires_at,
				flow: 'session',
				id: started.transaction_id,
			})
		})

		it.each([
			'console',
			'ghost',
		])('refuses the client %s, web or unknown', async (client_id) => {
			await expect(
				controller.createTransaction({
					client_id,
				}),
			).rejects.toBeInstanceOf(OAuthInvalidRequestException)
		})
	})

	describe('completeAuthorization', () => {
		it('answers the session itself, opened in the ledger with the origin and the context', async () => {
			const completion = await service.completeAuthorization(
				await start(),
				'user-1',
				{
					context: {
						method: 'code',
					},
					origin: ORIGIN,
				},
			)

			expect(completion).toEqual({
				access_token: expect.any(String),
				expires_at: expect.any(Number),
				refresh_token: expect.any(String),
				type: 'session',
			})
			expect(ledger.opened).toEqual([
				{
					...ORIGIN,
					client_id: 'member_app',
					context: {
						method: 'code',
					},
					expires_at: expect.any(Number),
					refresh_token_hash: hashRefreshToken(
						(completion as OAuthSessionTokens).refresh_token,
					),
					user_id: 'user-1',
				},
			])
			expect(
				claimsOf((completion as OAuthSessionTokens).access_token),
			).toMatchObject({
				session_id: 'session-1',
				user_id: 'user-1',
			})
			expect(
				nextActionResponseSchema.parse({
					next_action: completion,
				}),
			).toEqual({
				next_action: completion,
			})
		})

		it('answers a signed pair for the workspace, without a ledger', async () => {
			service = new OAuthService(OPTIONS, store, tokens)
			controller = new OAuthController(OPTIONS, service)

			const completion = await service.completeAuthorization(
				await start(),
				'user-1',
				{
					workspaceId: 'ws-1',
				},
			)

			await expect(
				tokens.verifyRefreshToken(
					(completion as OAuthSessionTokens).refresh_token,
				),
			).resolves.toEqual({
				user_id: 'user-1',
				workspace_id: 'ws-1',
			})
		})

		it('opens one session of two completions at once, and refuses the other as expired', async () => {
			const transactionId = await start()
			const settled = await Promise.allSettled([
				service.completeAuthorization(transactionId, 'user-1'),
				service.completeAuthorization(transactionId, 'user-1'),
			])

			expect(settled.map(({ status }) => status).sort()).toEqual([
				'fulfilled',
				'rejected',
			])
			expect(
				settled.find((result) => result.status === 'rejected')?.reason,
			).toBeInstanceOf(OAuthInvalidGrantException)
			expect(ledger.opened).toHaveLength(1)
		})
	})

	describe('identify', () => {
		it('answers choose_organization with nothing else, and the same transaction completes in a session', async () => {
			const transactionId = await start()
			const step = await service.identify(transactionId, 'user-1', {
				context: {
					method: 'password',
				},
				step: 'organization',
			})

			expect(step).toEqual({
				type: 'choose_organization',
			})
			await expect(service.readIdentification(transactionId)).resolves.toEqual({
				client_id: 'member_app',
				context: {
					method: 'password',
				},
				user_id: 'user-1',
			})
			await expect(
				service.completeAuthorization(transactionId, 'user-1'),
			).resolves.toMatchObject({
				type: 'session',
			})
		})

		it('refuses a transaction completed while the person was being identified, without bringing it back', async () => {
			const transactionId = await start()
			const [identified] = await Promise.allSettled([
				service.identify(transactionId, 'user-1', {
					step: 'organization',
				}),
				store.takeTransaction(transactionId),
			])

			expect(identified).toMatchObject({
				reason: expect.any(OAuthInvalidGrantException),
				status: 'rejected',
			})
			await expect(service.readTransaction(transactionId)).rejects.toThrow(
				EXPIRED,
			)
		})
	})

	describe('POST session:refresh', () => {
		it('answers both tokens in the body, stored by nobody, and touches no cookie', async () => {
			const session = await signIn()
			const response = createResponse()
			const refreshed = await controller.refreshSession(
				{
					client_id: 'member_app',
					refresh_token: session.refresh_token,
				},
				response,
			)

			expect(Object.keys(refreshed).sort()).toEqual([
				'access_token',
				'expires_at',
				'refresh_token',
			])
			expect(refreshed.refresh_token).not.toBe(session.refresh_token)
			expect(ledger.rotations[0]?.client_id).toBe('member_app')
			expect([
				...response.headers,
			]).toEqual([
				[
					'Cache-Control',
					'no-store',
				],
			])
		})

		it.each([
			'console',
			'ghost',
		])(
			'refuses the client %s, web or unknown, before the ledger sees the token',
			async (client_id) => {
				const session = await signIn()

				await expect(
					service.refreshSession(client_id, session.refresh_token),
				).rejects.toBeInstanceOf(OAuthInvalidGrantException)
				expect(ledger.rotations).toEqual([])
			},
		)

		it("refuses another app's session, and leaves it refreshing in its own", async () => {
			const session = await signIn('partner_app')

			await expect(
				service.refreshSession('member_app', session.refresh_token),
			).rejects.toBeInstanceOf(OAuthInvalidGrantException)
			await expect(
				service.refreshSession('partner_app', session.refresh_token),
			).resolves.toMatchObject({
				refresh_token: expect.any(String),
			})
		})

		it("refuses a web session's refresh token", async () => {
			const completion = await service.completeAuthorization(
				await authorize('console', WEB_CALLBACK),
				'user-1',
			)

			if (completion.type !== 'redirect') {
				throw new Error('a browser sign-in ends in a redirect')
			}

			const session = await service.exchangeCode({
				client_id: 'console',
				code: new URL(completion.url).searchParams.get('code') as string,
				code_verifier: verifier,
				redirect_uri: WEB_CALLBACK,
			})

			await expect(
				service.refreshSession('member_app', session.refresh_token),
			).rejects.toBeInstanceOf(OAuthInvalidGrantException)
		})

		it.each([
			'unknown',
			'signed-out',
		])('refuses an %s token as invalid_grant', async (kind) => {
			const session = await signIn()

			await service.signOut(session.refresh_token, 'member_app')

			await expect(
				service.refreshSession(
					'member_app',
					kind === 'unknown' ? 'made-up' : session.refresh_token,
				),
			).rejects.toBeInstanceOf(OAuthInvalidGrantException)
		})

		it('refuses a forged token as invalid_grant without a ledger too', async () => {
			service = new OAuthService(OPTIONS, store, tokens)

			await expect(
				service.refreshSession('member_app', 'not-a-token'),
			).rejects.toBeInstanceOf(OAuthInvalidGrantException)
		})

		it('answers a token repeated late, its answer lost, with the same successor, which then renews', async () => {
			const session = await signIn()
			const first = await service.refreshSession(
				'member_app',
				session.refresh_token,
			)
			const repeated = await service.refreshSession(
				'member_app',
				session.refresh_token,
			)

			expect(repeated.refresh_token).toBe(first.refresh_token)
			expect(claimsOf(repeated.access_token)).toMatchObject({
				session_id: 'session-1',
				user_id: 'user-1',
			})

			const second = await service.refreshSession(
				'member_app',
				first.refresh_token,
			)

			expect(second.refresh_token).not.toBe(first.refresh_token)
			await expect(
				service.refreshSession('member_app', session.refresh_token),
			).rejects.toBeInstanceOf(OAuthInvalidGrantException)
			await expect(
				service.refreshSession('member_app', second.refresh_token),
			).resolves.toMatchObject({
				refresh_token: expect.any(String),
			})
		})

		it('answers refreshes in parallel, on two processes, with one successor', async () => {
			const session = await signIn()
			const other = new OAuthService(OPTIONS, store, tokens, ledger)
			const answers = await Promise.all(
				[
					service,
					other,
					service,
				].map((process) =>
					process.refreshSession('member_app', session.refresh_token),
				),
			)
			const [successor, ...others] = new Set(
				answers.map(({ refresh_token }) => refresh_token),
			)

			expect(others).toEqual([])
			await expect(
				service.refreshSession('member_app', successor as string),
			).resolves.toMatchObject({
				refresh_token: expect.any(String),
			})
		})

		it('refuses the repetition once the secret changed, instead of a token that refreshes nothing', async () => {
			const session = await signIn()

			await service.refreshSession('member_app', session.refresh_token)

			const rekeyed = new OAuthService(
				{
					...OPTIONS,
					refreshTokenSecret: 'another-secret-long-enough-to-derive-with',
				},
				store,
				tokens,
				ledger,
			)

			await expect(
				rekeyed.refreshSession('member_app', session.refresh_token),
			).rejects.toBeInstanceOf(OAuthInvalidGrantException)
		})

		it('derives the successor under its own label, never the bare HMAC of the token', async () => {
			const session = await signIn()
			const refreshed = await service.refreshSession(
				'member_app',
				session.refresh_token,
			)

			expect(refreshed.refresh_token).toMatch(/^[\w-]{43}$/u)
			expect(refreshed.refresh_token).not.toBe(
				createHmac('sha256', SECRET)
					.update(session.refresh_token)
					.digest('base64url'),
			)
		})

		it('hands the same successor to a native client that keeps it in the cookie', async () => {
			const session = await signIn('partner_app')
			const first = await service.refresh(session.refresh_token, 'partner_app')
			const repeated = await service.refresh(
				session.refresh_token,
				'partner_app',
			)

			expect(first.refresh_token).toEqual(expect.any(String))
			expect(repeated.refresh_token).toBe(first.refresh_token)
		})
	})

	describe('how the transaction started decides, not the client', () => {
		it('still sends to its callback, under PKCE, a native client that started at authorize', async () => {
			const completion = await service.completeAuthorization(
				await authorize('partner_app', APP_CALLBACK),
				'user-1',
			)

			expect(completion).toEqual({
				type: 'redirect',
				url: expect.stringMatching(
					/^br\.com\.acme\.partner:\/callback\?code=/u,
				),
			})
			expect(ledger.opened).toEqual([])
		})

		it('answers a session to the same client when it started natively', async () => {
			await expect(
				service.completeAuthorization(await start('partner_app'), 'user-1'),
			).resolves.toMatchObject({
				type: 'session',
			})
		})

		it('refuses at authorize a native client with no callback registered', async () => {
			await expect(
				authorize('member_app', APP_CALLBACK),
			).rejects.toBeInstanceOf(OAuthInvalidRequestException)
		})
	})
})
