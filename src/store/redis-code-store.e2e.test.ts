import 'reflect-metadata'

import { randomBytes } from 'node:crypto'

import { Injectable } from '@nestjs/common'
import { Test } from '@nestjs/testing'
import {
	AccessModule,
	type AccessProfile,
	type AccessProfileResolver,
	AccessTokenService,
} from '@turystack/nestjs-access'
import { CACHE_ADAPTER_REDIS, CacheModule } from '@turystack/nestjs-cache'
import { Redis } from 'ioredis'
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest'

import { OAUTH_CODE_STORE } from '@/oauth.constants.js'
import { OAuthModule } from '@/oauth.module.js'
import { OAuthService } from '@/oauth.service.js'
import type {
	OAuthAuthorizationCode,
	OAuthAuthorizationCompletion,
	OAuthIdentificationStep,
	OAuthRedirectTransaction,
	OAuthSessionLedger,
} from '@/oauth.types.js'
import { deriveChallenge } from '@/pkce.js'
import { OAUTH_REDIS_KEY_PREFIX, RedisOAuthCodeStore } from '@/redis.js'

import { OAuthInvalidGrantException } from '@/exceptions/oauth.exceptions.js'

/**
 * No mocks: a real Redis at `TEST_REDIS_URL`, and two clients standing for
 * two API tasks. What a single process cannot show — a code issued by one
 * task and redeemed by the other — is the reason this store exists.
 */
const CONNECTION = process.env.TEST_REDIS_URL ?? 'redis://localhost:6380'

const REDIRECT_URI = 'https://app.example.com/callback'

const connect = () =>
	new Redis(CONNECTION, {
		// Fail loud when the server is not up: a suite that quietly passes with
		// no infrastructure is worse than one that is missing.
		maxRetriesPerRequest: 1,
		retryStrategy: () => null,
	})

function transaction(overrides: Partial<OAuthRedirectTransaction> = {}) {
	return {
		client_id: 'web',
		code_challenge: 'challenge',
		expires_at: Date.now() + 60_000,
		flow: 'redirect',
		id: 'transaction-1',
		redirect_uri: REDIRECT_URI,
		...overrides,
	} satisfies OAuthRedirectTransaction
}

function code(overrides: Partial<OAuthAuthorizationCode> = {}) {
	return {
		client_id: 'web',
		code: 'code-1',
		code_challenge: 'challenge',
		expires_at: Date.now() + 60_000,
		redirect_uri: REDIRECT_URI,
		user_id: 'user-1',
		...overrides,
	} satisfies OAuthAuthorizationCode
}

/** The URL of a sign-in that ends, or goes on, in the browser. */
function urlOf(next: OAuthAuthorizationCompletion | OAuthIdentificationStep) {
	if (next.type !== 'redirect') {
		throw new Error(`expected a redirect, got ${next.type}`)
	}

	return next.url
}

let firstTaskClient: Redis
let secondTaskClient: Redis
let firstTaskStore: RedisOAuthCodeStore
let secondTaskStore: RedisOAuthCodeStore

beforeAll(async () => {
	firstTaskClient = connect()
	secondTaskClient = connect()

	await firstTaskClient.ping()
	await secondTaskClient.ping()

	firstTaskStore = new RedisOAuthCodeStore(firstTaskClient)
	secondTaskStore = new RedisOAuthCodeStore(secondTaskClient)
})

afterAll(async () => {
	await firstTaskClient?.quit()
	await secondTaskClient?.quit()
})

beforeEach(async () => {
	await firstTaskClient.flushdb()
})

describe('RedisOAuthCodeStore · real server, two tasks', () => {
	it('reads on one task the transaction the other saved, without consuming it', async () => {
		await firstTaskStore.saveTransaction(transaction())

		expect(await secondTaskStore.readTransaction('transaction-1')).toEqual(
			transaction({
				expires_at: expect.any(Number),
			}),
		)
		expect(await firstTaskStore.readTransaction('transaction-1')).not.toBeNull()
	})

	it('keeps the step a transaction recorded on another task', async () => {
		await firstTaskStore.saveTransaction(transaction())
		await secondTaskStore.saveTransaction(
			transaction({
				context: {
					method: 'password',
				},
				user_id: 'user-1',
			}),
		)

		expect(await firstTaskStore.readTransaction('transaction-1')).toMatchObject(
			{
				context: {
					method: 'password',
				},
				user_id: 'user-1',
			},
		)
	})

	it('expires each record at its own expires_at, in Redis', async () => {
		const expiresAt = Date.now() + 30_000

		await firstTaskStore.saveTransaction(
			transaction({
				expires_at: expiresAt,
			}),
		)

		const [key] = await firstTaskClient.keys(
			`${OAUTH_REDIS_KEY_PREFIX}:transaction:*`,
		)
		const expiryTime = await firstTaskClient.pexpiretime(key as string)

		expect(expiryTime).toBe(expiresAt)
	})

	it('stores nothing for a record already expired, and drops the one it replaces', async () => {
		await firstTaskStore.saveTransaction(transaction())
		await firstTaskStore.saveTransaction(
			transaction({
				// Past on Redis's clock too, which may run behind this one.
				expires_at: Date.now() - 60_000,
			}),
		)

		expect(await secondTaskStore.readTransaction('transaction-1')).toBeNull()
		expect(await firstTaskClient.dbsize()).toBe(0)
	})

	it('refuses on read a record whose expires_at passed before Redis dropped it', async () => {
		await firstTaskStore.saveTransaction(transaction())

		const [key] = await firstTaskClient.keys(
			`${OAUTH_REDIS_KEY_PREFIX}:transaction:*`,
		)

		// Redis's clock behind the API's: the key outlives the record.
		await firstTaskClient.set(
			key as string,
			JSON.stringify(
				transaction({
					expires_at: Date.now() - 1,
				}),
			),
			'PX',
			60_000,
		)

		expect(await secondTaskStore.readTransaction('transaction-1')).toBeNull()
	})

	it('takes a transaction for every task', async () => {
		await firstTaskStore.saveTransaction(transaction())

		expect(
			await secondTaskStore.takeTransaction('transaction-1'),
		).toMatchObject({
			id: 'transaction-1',
		})
		expect(await firstTaskStore.readTransaction('transaction-1')).toBeNull()
	})

	it('hands a transaction to exactly one of many takers on two tasks at once, updates in flight included', async () => {
		for (let round = 0; round < 10; round++) {
			const id = `transaction-race-${round}`

			await firstTaskStore.saveTransaction(
				transaction({
					id,
				}),
			)

			const taken = await Promise.all(
				Array.from(
					{
						length: 16,
					},
					async (_, taker) => {
						const store = taker % 2 === 0 ? firstTaskStore : secondTaskStore

						if (taker % 4 === 0) {
							await store.updateTransaction(
								transaction({
									id,
									user_id: 'user-1',
								}),
							)
						}

						return store.takeTransaction(id)
					},
				),
			)

			expect(taken.filter((found) => found !== null)).toEqual([
				expect.objectContaining({
					id,
				}),
			])
			expect(await firstTaskStore.readTransaction(id)).toBeNull()
		}
	})

	it('never brings back with an update a transaction another task took', async () => {
		await firstTaskStore.saveTransaction(transaction())
		await secondTaskStore.takeTransaction('transaction-1')

		expect(await firstTaskStore.updateTransaction(transaction())).toBe(false)
		expect(await secondTaskStore.readTransaction('transaction-1')).toBeNull()
	})

	it('hands a code to exactly one of two tasks redeeming it at once', async () => {
		await firstTaskStore.saveCode(code())

		const taken = await Promise.all([
			firstTaskStore.takeCode('code-1'),
			secondTaskStore.takeCode('code-1'),
		])

		expect(taken.filter((found) => found !== null)).toHaveLength(1)
		expect(await firstTaskStore.takeCode('code-1')).toBeNull()
	})

	it('keys by digest: no code, transaction id or token hash appears in the keyspace', async () => {
		await firstTaskStore.saveTransaction(transaction())
		await firstTaskStore.saveCode(code())
		await firstTaskStore.revokeRefreshToken({
			expires_at: Date.now() + 60_000,
			token_hash: 'token-hash-1',
		})

		const keys = await firstTaskClient.keys('*')

		expect(keys).toHaveLength(3)

		for (const key of keys) {
			expect(key).toMatch(/^oauth:(transaction|code|revoked):[0-9a-f]{64}$/)
			expect(key).not.toContain('transaction-1')
			expect(key).not.toContain('code-1')
			expect(key).not.toContain('token-hash-1')
		}
	})

	it('remembers a sign-out on every task until the token would have expired', async () => {
		await firstTaskStore.revokeRefreshToken({
			expires_at: Date.now() + 60_000,
			token_hash: 'token-hash-1',
		})

		expect(await secondTaskStore.isRefreshTokenRevoked('token-hash-1')).toBe(
			true,
		)
		expect(await secondTaskStore.isRefreshTokenRevoked('token-hash-2')).toBe(
			false,
		)

		await firstTaskStore.revokeRefreshToken({
			expires_at: Date.now() - 1,
			token_hash: 'token-hash-3',
		})

		expect(await secondTaskStore.isRefreshTokenRevoked('token-hash-3')).toBe(
			false,
		)
	})

	it('fails the request, not open, when Redis is unreachable', async () => {
		const unreachable = new Redis('redis://127.0.0.1:1', {
			lazyConnect: true,
			maxRetriesPerRequest: 0,
			retryStrategy: () => null,
		})
		const store = new RedisOAuthCodeStore(unreachable)

		await expect(store.isRefreshTokenRevoked('token-hash-1')).rejects.toThrow()

		unreachable.disconnect()
	})
})

describe('OAuthService on two tasks sharing Redis', () => {
	const verifier = randomBytes(32).toString('base64url')
	const tokens = new AccessTokenService({
		permissions: {},
		secret: 'a-secret-long-enough-for-hs256-signing',
	})
	const options = {
		clients: [
			{
				id: 'web',
				redirectUris: [
					REDIRECT_URI,
				],
			},
			{
				id: 'member',
				platform: 'native' as const,
			},
		],
		refreshTokenSecret: 'k'.repeat(32),
		signInUrl: 'https://auth.example.com/',
	}

	it('opens exactly one session of many native completions on two tasks at once', async () => {
		for (let round = 0; round < 10; round++) {
			const opened: string[] = []
			const ledger: OAuthSessionLedger = {
				open: async ({ user_id }) => ({
					session_id: `session-${opened.push(user_id)}`,
				}),
				revoke: async () => undefined,
				rotate: async () => ({
					outcome: 'refused',
				}),
			}
			const first = new OAuthService(options, firstTaskStore, tokens, ledger)
			const second = new OAuthService(options, secondTaskStore, tokens, ledger)
			const { transaction_id } = await first.startTransaction('member')

			await second.identify(transaction_id, 'user-1', {
				step: 'organization',
			})

			const settled = await Promise.allSettled(
				Array.from(
					{
						length: 16,
					},
					(_, index) =>
						(index % 2 === 0 ? first : second).completeAuthorization(
							transaction_id,
							'user-1',
						),
				),
			)
			const refused = settled.filter((result) => result.status === 'rejected')

			expect(opened).toEqual([
				'user-1',
			])
			expect(refused).toHaveLength(15)

			for (const { reason } of refused) {
				expect(reason).toBeInstanceOf(OAuthInvalidGrantException)
			}
		}
	})

	it('issues exactly one code of two browser completions on two tasks at once', async () => {
		const first = new OAuthService(options, firstTaskStore, tokens)
		const second = new OAuthService(options, secondTaskStore, tokens)
		const started = new URL(
			await first.authorize({
				client_id: 'web',
				code_challenge: deriveChallenge(verifier),
				code_challenge_method: 'S256',
				redirect_uri: REDIRECT_URI,
			}),
		)
		const transactionId = started.searchParams.get('transaction_id') as string
		const settled = await Promise.allSettled([
			first.completeAuthorization(transactionId, 'user-1'),
			second.completeAuthorization(transactionId, 'user-1'),
		])

		expect(settled.map(({ status }) => status).sort()).toEqual([
			'fulfilled',
			'rejected',
		])
	})

	it('completes on the second task a PKCE sign-in started on the first, once', async () => {
		const firstTask = new OAuthService(options, firstTaskStore, tokens)
		const secondTask = new OAuthService(options, secondTaskStore, tokens)

		const started = new URL(
			await firstTask.authorize({
				client_id: 'web',
				code_challenge: deriveChallenge(verifier),
				code_challenge_method: 'S256',
				redirect_uri: REDIRECT_URI,
			}),
		)
		const back = new URL(
			urlOf(
				await secondTask.completeAuthorization(
					started.searchParams.get('transaction_id') as string,
					'user-1',
				),
			),
		)
		const exchange = {
			client_id: 'web',
			code: back.searchParams.get('code') as string,
			code_verifier: verifier,
			redirect_uri: REDIRECT_URI,
		}
		const session = await firstTask.exchangeCode(exchange)

		expect(session.access_token).toEqual(expect.any(String))
		await expect(secondTask.exchangeCode(exchange)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)

		// A sign-out on one task is refused by the other.
		await secondTask.signOut(session.refresh_token as string)
		await expect(
			firstTask.refresh(session.refresh_token as string),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
	})
})

@Injectable()
class StubProfileResolver implements AccessProfileResolver {
	resolveProfile(): Promise<AccessProfile | null> {
		return Promise.resolve(null)
	}
}

describe('OAuthModule with the Redis store', () => {
	it('builds the store on the client CacheModule connected', async () => {
		const moduleRef = await Test.createTestingModule({
			imports: [
				CacheModule.register({
					adapter: 'redis',
					redis: {
						url: CONNECTION,
					},
				}),
				AccessModule.register({
					permissions: {},
					profileResolver: StubProfileResolver,
					secret: 'a-secret-long-enough-for-hs256-signing',
				}),
				OAuthModule.register({
					clients: [],
					signInUrl: 'https://auth.example.com/',
					store: RedisOAuthCodeStore,
				}),
			],
		}).compile()

		try {
			const store = moduleRef.get(OAUTH_CODE_STORE)
			const client = moduleRef.get<Redis>(CACHE_ADAPTER_REDIS)

			expect(store).toBeInstanceOf(RedisOAuthCodeStore)

			await store.saveTransaction(transaction())

			expect(await client.dbsize()).toBe(1)
			expect(
				await secondTaskStore.readTransaction('transaction-1'),
			).not.toBeNull()
		} finally {
			await moduleRef.close()
		}
	})
})
