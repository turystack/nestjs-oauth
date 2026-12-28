import 'reflect-metadata'

import { randomBytes } from 'node:crypto'

import { Injectable } from '@nestjs/common'
import { Test, type TestingModule } from '@nestjs/testing'
import {
	AccessModule,
	type AccessProfile,
	type AccessProfileResolver,
	AccessTokenService,
} from '@turystack/nestjs-access'
import {
	DatabaseModule,
	DatabaseService,
	defineDatabaseSchema,
	Transactional,
} from '@turystack/nestjs-database'
import {
	createSchemaBuilder,
	materializeSchema,
} from '@turystack/nestjs-database/postgresql'
import { schemaStatements } from '@turystack/nestjs-database/testing'
import { getTableConfig, type PgColumn } from 'drizzle-orm/pg-core'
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

import { OAuthInvalidGrantException } from '@/exceptions/oauth.exceptions.js'
import {
	OAUTH_STORE_SWEEP_BATCH_SIZE,
	PostgresqlOAuthCodeStore,
} from '@/store/postgresql-code-store.js'
import {
	OAUTH_STORE_RECORD_TABLE,
	oauthStoreTables,
} from '@/store/postgresql-code-store.schema.js'

/**
 * No mocks: a real Postgres at `TEST_DATABASE_URL`, and two applications —
 * two connection pools — standing for two API tasks. What one process cannot
 * show is why this store exists: a code issued by one task and redeemed by the
 * other, and exactly one winner when both redeem it at once.
 */
const DATABASE_URL =
	process.env.TEST_DATABASE_URL ??
	'postgres://turystack:turystack@localhost:5442/turystack_test'

const REDIRECT_URI = 'https://app.example.com/callback'

/** The project's schema, as the generated project declares it. */
const databaseSchema = defineDatabaseSchema((schema) => ({
	...oauthStoreTables(schema),
}))

type RawClient = {
	execute(query: string): Promise<{
		rows: Record<string, unknown>[]
	}>
	transaction<Result>(
		work: (transaction: RawClient) => Promise<Result>,
	): Promise<Result>
}

const pause = (milliseconds: number) =>
	new Promise((resolve) => setTimeout(resolve, milliseconds))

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

@Injectable()
class TransactionalCaller {
	constructor(private readonly store: PostgresqlOAuthCodeStore) {}

	@Transactional()
	async saveCodeThenFail(saved: OAuthAuthorizationCode): Promise<void> {
		await this.store.saveCode(saved)

		throw new Error('the operation fails after saving')
	}
}

async function startTask(): Promise<TestingModule> {
	const moduleRef = await Test.createTestingModule({
		imports: [
			DatabaseModule.register({
				adapter: 'postgresql',
				postgresql: {
					url: DATABASE_URL,
				},
				schemaResolver: databaseSchema,
			}),
		],
		providers: [
			PostgresqlOAuthCodeStore,
			TransactionalCaller,
		],
	}).compile()

	await moduleRef.init()

	return moduleRef
}

let firstTask: TestingModule
let secondTask: TestingModule
let firstTaskStore: PostgresqlOAuthCodeStore
let secondTaskStore: PostgresqlOAuthCodeStore
let database: RawClient

const rows = async () =>
	(
		await database.execute(
			`select kind, oauth_store_record_id, payload, expires_at from ${OAUTH_STORE_RECORD_TABLE} order by oauth_store_record_id`,
		)
	).rows

beforeAll(async () => {
	firstTask = await startTask()
	secondTask = await startTask()
	firstTaskStore = firstTask.get(PostgresqlOAuthCodeStore)
	secondTaskStore = secondTask.get(PostgresqlOAuthCodeStore)
	database = firstTask.get(DatabaseService).raw as unknown as RawClient

	await database.execute(`drop table if exists ${OAUTH_STORE_RECORD_TABLE}`)

	for (const statement of schemaStatements(databaseSchema)) {
		await database.execute(statement)
	}
})

afterAll(async () => {
	await database?.execute(`drop table if exists ${OAUTH_STORE_RECORD_TABLE}`)
	await firstTask?.close()
	await secondTask?.close()
})

beforeEach(async () => {
	await database.execute(`delete from ${OAUTH_STORE_RECORD_TABLE}`)
})

describe('oauthStoreTables · the table the project declares', () => {
	it('declares exactly the columns, types, key and index the store needs, is_test included', async () => {
		const table = materializeSchema(
			oauthStoreTables(createSchemaBuilder()),
		).oauth_store_record
		const config = getTableConfig(table)
		const declared = (config.columns as PgColumn[])
			.map((column) => ({
				has_default: column.hasDefault,
				name: column.name,
				not_null: column.notNull,
				primary: column.primary,
				type: column.getSQLType(),
			}))
			.sort((left, right) => left.name.localeCompare(right.name))

		expect(config.name).toBe(OAUTH_STORE_RECORD_TABLE)
		expect(declared).toEqual([
			{
				has_default: true,
				name: 'created_at',
				not_null: true,
				primary: false,
				type: 'timestamp with time zone',
			},
			{
				has_default: false,
				name: 'expires_at',
				not_null: true,
				primary: false,
				type: 'timestamp with time zone',
			},
			{
				has_default: true,
				name: 'is_test',
				not_null: true,
				primary: false,
				type: 'boolean',
			},
			{
				has_default: false,
				name: 'kind',
				not_null: true,
				primary: false,
				type: 'text',
			},
			{
				has_default: false,
				name: 'oauth_store_record_id',
				not_null: true,
				primary: true,
				type: 'text',
			},
			{
				has_default: false,
				name: 'payload',
				not_null: true,
				primary: false,
				type: 'jsonb',
			},
		])
		expect(
			config.indexes.map((index) => ({
				columns: index.config.columns.map(
					(column) => (column as PgColumn).name,
				),
				name: index.config.name,
				unique: index.config.unique,
			})),
		).toEqual([
			{
				columns: [
					'expires_at',
				],
				name: 'oauth_store_record_expires_at_index',
				unique: false,
			},
		])

		// The table this suite created matches the declaration column by column.
		const created = (
			await database.execute(
				`select column_name as name, data_type as type, is_nullable = 'NO' as not_null, column_default is not null as has_default from information_schema.columns where table_name = '${OAUTH_STORE_RECORD_TABLE}' order by column_name`,
			)
		).rows

		expect(created).toEqual(
			declared.map(({ has_default, name, not_null, type }) => ({
				has_default,
				name,
				not_null,
				type,
			})),
		)
	})
})

describe('PostgresqlOAuthCodeStore · real Postgres, two tasks', () => {
	it('reads on one task the transaction the other saved, without consuming it', async () => {
		await firstTaskStore.saveTransaction(transaction())

		expect(await secondTaskStore.readTransaction('transaction-1')).toEqual(
			transaction({
				expires_at: expect.any(Number),
			}),
		)
		expect(await firstTaskStore.readTransaction('transaction-1')).not.toBeNull()
	})

	it('keeps the step a transaction recorded on another task, in one row', async () => {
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
		expect(await rows()).toHaveLength(1)
	})

	it('stores each record with its own expires_at', async () => {
		const expiresAt = Date.now() + 30_000

		await firstTaskStore.saveTransaction(
			transaction({
				expires_at: expiresAt,
			}),
		)

		const [row] = (
			await database.execute(
				`select (extract(epoch from expires_at) * 1000)::bigint::text as expires_at_milliseconds from ${OAUTH_STORE_RECORD_TABLE}`,
			)
		).rows

		expect(Number(row?.expires_at_milliseconds)).toBe(expiresAt)
	})

	it('never returns a record past its expires_at, swept or not', async () => {
		const expiresAt = Date.now() + 300

		await firstTaskStore.saveTransaction(
			transaction({
				expires_at: expiresAt,
			}),
		)
		await firstTaskStore.saveCode(
			code({
				expires_at: expiresAt,
			}),
		)
		await firstTaskStore.revokeRefreshToken({
			expires_at: expiresAt,
			token_hash: 'token-hash-1',
		})

		expect(
			await secondTaskStore.readTransaction('transaction-1'),
		).not.toBeNull()
		expect(await secondTaskStore.isRefreshTokenRevoked('token-hash-1')).toBe(
			true,
		)

		await pause(expiresAt - Date.now() + 50)

		// Still in the table: nothing wrote since, so nothing swept.
		expect(await rows()).toHaveLength(3)
		expect(await secondTaskStore.readTransaction('transaction-1')).toBeNull()
		expect(await secondTaskStore.isRefreshTokenRevoked('token-hash-1')).toBe(
			false,
		)
		expect(await secondTaskStore.takeCode('code-1')).toBeNull()
	})

	it('stores nothing for a record already expired, and drops the one it replaces', async () => {
		await firstTaskStore.saveTransaction(transaction())
		await firstTaskStore.saveTransaction(
			transaction({
				expires_at: Date.now() - 1,
			}),
		)

		expect(await secondTaskStore.readTransaction('transaction-1')).toBeNull()
		expect(await rows()).toHaveLength(0)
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

	it('hands a code to exactly one of many takers on two tasks at once', async () => {
		for (let round = 0; round < 10; round++) {
			const value = `code-race-${round}`

			await firstTaskStore.saveCode(
				code({
					code: value,
				}),
			)

			const taken = await Promise.all(
				Array.from(
					{
						length: 16,
					},
					(_, taker) =>
						(taker % 2 === 0 ? firstTaskStore : secondTaskStore).takeCode(
							value,
						),
				),
			)

			expect(taken.filter((found) => found !== null)).toEqual([
				expect.objectContaining({
					code: value,
				}),
			])
		}

		expect(await rows()).toHaveLength(0)
	})

	it('consumes a code once: a replay finds nothing', async () => {
		await firstTaskStore.saveCode(code())

		expect(await secondTaskStore.takeCode('code-1')).toMatchObject({
			code: 'code-1',
			user_id: 'user-1',
		})
		expect(await firstTaskStore.takeCode('code-1')).toBeNull()
	})

	it('sweeps expired rows on the next write, and leaves live ones', async () => {
		const expiresAt = Date.now() + 200

		await firstTaskStore.saveCode(
			code({
				code: 'code-expiring',
				expires_at: expiresAt,
			}),
		)
		await firstTaskStore.saveTransaction(
			transaction({
				id: 'transaction-live',
			}),
		)
		await pause(expiresAt - Date.now() + 50)

		expect(await rows()).toHaveLength(2)

		await secondTaskStore.saveTransaction(transaction())

		const kept = await rows()

		expect(kept).toHaveLength(2)
		expect(kept.map((row) => row.kind).sort()).toEqual([
			'transaction',
			'transaction',
		])
	})

	it('sweeps past an expired row another transaction holds, without waiting for it', async () => {
		const expiresAt = Date.now() + 200

		await firstTaskStore.saveCode(
			code({
				code: 'code-held',
				expires_at: expiresAt,
			}),
		)
		await pause(expiresAt - Date.now() + 50)

		const outcome = await database.transaction(async (holder) => {
			// Another task holds the expired row, as a takeCode in flight would.
			await holder.execute(
				`select oauth_store_record_id from ${OAUTH_STORE_RECORD_TABLE} for update`,
			)

			return Promise.race([
				secondTaskStore.saveTransaction(transaction()).then(() => 'saved'),
				pause(2000).then(() => 'waited on the lock'),
			])
		})

		expect(outcome).toBe('saved')

		const kept = await rows()

		// The held row is left for a later sweep; the new transaction is written.
		expect(kept.map((row) => row.kind).sort()).toEqual([
			'authorization_code',
			'transaction',
		])
	})

	it('empties every expired row with deleteExpired, past one batch', async () => {
		const total = OAUTH_STORE_SWEEP_BATCH_SIZE * 2 + 5
		const past = new Date(Date.now() - 1000).toISOString()

		await database.execute(
			`insert into ${OAUTH_STORE_RECORD_TABLE} (oauth_store_record_id, kind, payload, expires_at) select 'transaction:' || n, 'transaction', '{}'::jsonb, '${past}' from generate_series(1, ${total}) n`,
		)
		await firstTaskStore.saveTransaction(transaction())

		expect(await rows()).toHaveLength(total - OAUTH_STORE_SWEEP_BATCH_SIZE + 1)
		expect(await secondTaskStore.deleteExpired()).toBe(
			total - OAUTH_STORE_SWEEP_BATCH_SIZE,
		)
		expect(await rows()).toHaveLength(1)
	})

	it('keys by digest: no code, transaction id or token hash appears in a key', async () => {
		await firstTaskStore.saveTransaction(transaction())
		await firstTaskStore.saveCode(code())
		await firstTaskStore.revokeRefreshToken({
			expires_at: Date.now() + 60_000,
			token_hash: 'token-hash-1',
		})

		const stored = await rows()

		expect(stored).toHaveLength(3)

		for (const row of stored) {
			expect(row.oauth_store_record_id).toMatch(
				/^(transaction|authorization_code|revoked_refresh_token):[0-9a-f]{64}$/,
			)
			expect(row.oauth_store_record_id).not.toContain('transaction-1')
			expect(row.oauth_store_record_id).not.toContain('code-1')
			expect(row.oauth_store_record_id).not.toContain('token-hash-1')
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

	it('runs on the transaction in flight: a rollback takes the code with it', async () => {
		await expect(
			firstTask.get(TransactionalCaller).saveCodeThenFail(code()),
		).rejects.toThrow('the operation fails after saving')

		expect(await secondTaskStore.takeCode('code-1')).toBeNull()
		expect(await rows()).toHaveLength(0)
	})

	it('fails the request, not open, when the table is missing', async () => {
		await database.execute(
			`alter table ${OAUTH_STORE_RECORD_TABLE} rename to oauth_store_record_hidden`,
		)

		try {
			await expect(
				firstTaskStore.isRefreshTokenRevoked('token-hash-1'),
			).rejects.toThrow()
		} finally {
			await database.execute(
				`alter table oauth_store_record_hidden rename to ${OAUTH_STORE_RECORD_TABLE}`,
			)
		}
	})
})

describe('OAuthService on two tasks sharing Postgres', () => {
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
		const back = new URL(
			urlOf(
				await second.completeAuthorization(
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
		const session = await first.exchangeCode(exchange)

		expect(session.access_token).toEqual(expect.any(String))
		await expect(second.exchangeCode(exchange)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)

		// A sign-out on one task is refused by the other.
		await second.signOut(session.refresh_token as string)
		await expect(
			first.refresh(session.refresh_token as string),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
	})
})

@Injectable()
class StubProfileResolver implements AccessProfileResolver {
	resolveProfile(): Promise<AccessProfile | null> {
		return Promise.resolve(null)
	}
}

describe('OAuthModule with the Postgres store', () => {
	it('builds the store on the repository DatabaseModule provides', async () => {
		const moduleRef = await Test.createTestingModule({
			imports: [
				DatabaseModule.register({
					adapter: 'postgresql',
					postgresql: {
						url: DATABASE_URL,
					},
					schemaResolver: databaseSchema,
				}),
				AccessModule.register({
					permissions: {},
					profileResolver: StubProfileResolver,
					secret: 'a-secret-long-enough-for-hs256-signing',
				}),
				OAuthModule.register({
					clients: [],
					signInUrl: 'https://auth.example.com/',
					store: PostgresqlOAuthCodeStore,
				}),
			],
		}).compile()

		try {
			const store = moduleRef.get(OAUTH_CODE_STORE)

			expect(store).toBeInstanceOf(PostgresqlOAuthCodeStore)

			await store.saveTransaction(transaction())

			expect(
				await secondTaskStore.readTransaction('transaction-1'),
			).not.toBeNull()
		} finally {
			await moduleRef.close()
		}
	})
})
