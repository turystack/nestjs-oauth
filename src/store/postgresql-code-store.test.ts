import 'reflect-metadata'

import { createHash } from 'node:crypto'

import { getRepositoryToken } from '@turystack/nestjs-database'
import {
	createSchemaBuilder,
	materializeSchema,
} from '@turystack/nestjs-database/postgresql'
import { getTableConfig } from 'drizzle-orm/pg-core'
import { describe, expect, it, vi } from 'vitest'

import {
	OAUTH_STORE_SWEEP_BATCH_SIZE,
	PostgresqlOAuthCodeStore,
} from '@/store/postgresql-code-store.js'
import {
	OAUTH_STORE_RECORD_TABLE,
	oauthStoreTables,
} from '@/store/postgresql-code-store.schema.js'

/**
 * The calls the store makes, against a repository that records them, and the
 * operators a `where` callback is handed, as data. What they mean on a real
 * server — expiry, one winner per code, the sweep — is proven in
 * `postgresql-code-store.e2e.test.ts`.
 */
const operators = {
	and: (...conditions: unknown[]) => ({
		and: conditions,
	}),
	eq: (column: unknown, value: unknown) => ({
		eq: [
			column,
			value,
		],
	}),
	gt: (column: unknown, value: unknown) => ({
		gt: [
			column,
			value,
		],
	}),
	sql: Object.assign(
		(strings: TemplateStringsArray, ...values: unknown[]) => ({
			sql: strings.join('?'),
			values,
		}),
		{
			identifier: (name: string) => ({
				identifier: name,
			}),
		},
	),
}

const fields = {
	created_at: 'created_at',
	expires_at: 'expires_at',
	kind: 'kind',
	oauth_store_record_id: 'oauth_store_record_id',
	payload: 'payload',
}

type WhereCallback = (
	columns: typeof fields,
	given: typeof operators,
) => unknown

function recordingRepository(
	options: {
		found?: unknown
		deleted?: unknown[]
		exists?: boolean
		updated?: unknown[]
	} = {},
) {
	const repository = {
		deleteMany: vi.fn(async () => options.deleted ?? []),
		exists: vi.fn(async () => options.exists ?? false),
		findFirst: vi.fn(async () => options.found),
		updateMany: vi.fn(async () => options.updated ?? []),
		upsert: vi.fn(async () => ({})),
	}

	return {
		repository,
		store: new PostgresqlOAuthCodeStore(repository as never),
	}
}

/** The `where` of a call, read back as data. */
function whereOf(call: unknown[] | undefined): unknown {
	const [options] = (call ?? []) as {
		where: WhereCallback
	}[]

	if (!options) {
		throw new Error('the repository was not called')
	}

	return options.where(fields, operators)
}

const digest = (value: string) =>
	createHash('sha256').update(value).digest('hex')

const transaction = (expiresAt: number) => ({
	client_id: 'web',
	code_challenge: 'challenge',
	expires_at: expiresAt,
	flow: 'redirect' as const,
	id: 'transaction-1',
	redirect_uri: 'https://app.example.com/callback',
})

describe('PostgresqlOAuthCodeStore', () => {
	it('asks DatabaseModule for the repository of oauth_store_record', () => {
		const parameters = Reflect.getMetadata(
			'self:paramtypes',
			PostgresqlOAuthCodeStore,
		) as {
			index: number
			param: string
		}[]

		expect(parameters).toEqual([
			{
				index: 0,
				param: getRepositoryToken(OAUTH_STORE_RECORD_TABLE),
			},
		])
	})

	it('sweeps one batch, then upserts a transaction under the digest of its id', async () => {
		const { repository, store } = recordingRepository()
		const expiresAt = Date.now() + 60_000

		await store.saveTransaction(transaction(expiresAt))

		const sweep = whereOf(repository.deleteMany.mock.calls[0]) as {
			sql: string
			values: unknown[]
		}

		expect(sweep.sql).toContain('for update skip locked')
		expect(sweep.values).toEqual([
			'oauth_store_record_id',
			{
				identifier: OAUTH_STORE_RECORD_TABLE,
			},
			expect.any(Date),
			OAUTH_STORE_SWEEP_BATCH_SIZE,
		])
		expect(repository.upsert).toHaveBeenCalledWith({
			data: {
				expires_at: new Date(expiresAt),
				kind: 'transaction',
				oauth_store_record_id: `transaction:${digest('transaction-1')}`,
				payload: transaction(expiresAt),
			},
			target: [
				'oauth_store_record_id',
			],
		})
	})

	it('removes the row instead of writing a record already expired', async () => {
		const { repository, store } = recordingRepository()

		await store.saveTransaction(transaction(Date.now() - 1))

		expect(repository.upsert).not.toHaveBeenCalled()
		expect(whereOf(repository.deleteMany.mock.calls[1])).toEqual({
			eq: [
				'oauth_store_record_id',
				`transaction:${digest('transaction-1')}`,
			],
		})
	})

	it('reads a transaction only while it is unexpired', async () => {
		const stored = transaction(Date.now() + 60_000)
		const { repository, store } = recordingRepository({
			found: {
				payload: stored,
			},
		})

		expect(await store.readTransaction('transaction-1')).toEqual(stored)
		expect(whereOf(repository.findFirst.mock.calls[0])).toEqual({
			and: [
				{
					eq: [
						'oauth_store_record_id',
						`transaction:${digest('transaction-1')}`,
					],
				},
				{
					gt: [
						'expires_at',
						expect.any(Date),
					],
				},
			],
		})
	})

	it('answers null for a transaction it does not find', async () => {
		const { store } = recordingRepository()

		expect(await store.readTransaction('transaction-1')).toBeNull()
	})

	it('takes a transaction with one delete, by the digest of its id', async () => {
		const stored = transaction(Date.now() + 60_000)
		const { repository, store } = recordingRepository({
			deleted: [
				{
					expires_at: new Date(stored.expires_at),
					payload: stored,
				},
			],
		})

		expect(await store.takeTransaction('transaction-1')).toEqual(stored)
		expect(repository.deleteMany).toHaveBeenCalledTimes(1)
		expect(whereOf(repository.deleteMany.mock.calls[0])).toEqual({
			eq: [
				'oauth_store_record_id',
				`transaction:${digest('transaction-1')}`,
			],
		})
	})

	it('updates a transaction in place, and says when no pending row was left', async () => {
		const pending = transaction(Date.now() + 60_000)
		const { repository, store } = recordingRepository({
			updated: [
				{
					oauth_store_record_id: 'transaction:digest',
				},
			],
		})

		expect(await store.updateTransaction(pending)).toBe(true)
		expect(repository.upsert).not.toHaveBeenCalled()
		expect(repository.updateMany).toHaveBeenCalledWith(
			expect.objectContaining({
				data: {
					payload: pending,
				},
			}),
		)
		expect(whereOf(repository.updateMany.mock.calls[0])).toEqual({
			and: [
				{
					eq: [
						'oauth_store_record_id',
						`transaction:${digest('transaction-1')}`,
					],
				},
				{
					gt: [
						'expires_at',
						expect.any(Date),
					],
				},
			],
		})
		expect(await recordingRepository().store.updateTransaction(pending)).toBe(
			false,
		)
	})

	it('writes a code under the digest of its value', async () => {
		const { repository, store } = recordingRepository()

		await store.saveCode({
			client_id: 'web',
			code: 'code-1',
			code_challenge: 'challenge',
			expires_at: Date.now() + 60_000,
			redirect_uri: 'https://app.example.com/callback',
			user_id: 'user-1',
		})

		expect(repository.upsert).toHaveBeenCalledWith(
			expect.objectContaining({
				data: expect.objectContaining({
					kind: 'authorization_code',
					oauth_store_record_id: `authorization_code:${digest('code-1')}`,
				}),
			}),
		)
	})

	it('takes a code with one delete, and hands it back while unexpired', async () => {
		const payload = {
			code: 'code-1',
		}
		const { repository, store } = recordingRepository({
			deleted: [
				{
					expires_at: new Date(Date.now() + 60_000),
					payload,
				},
			],
		})

		expect(await store.takeCode('code-1')).toEqual(payload)
		expect(repository.deleteMany).toHaveBeenCalledTimes(1)
		expect(whereOf(repository.deleteMany.mock.calls[0])).toEqual({
			eq: [
				'oauth_store_record_id',
				`authorization_code:${digest('code-1')}`,
			],
		})
	})

	it('deletes an expired code it takes, and hands back nothing', async () => {
		const { store } = recordingRepository({
			deleted: [
				{
					expires_at: new Date(Date.now() - 1),
					payload: {
						code: 'code-1',
					},
				},
			],
		})

		expect(await store.takeCode('code-1')).toBeNull()
	})

	it('answers null for a code nobody saved', async () => {
		const { store } = recordingRepository()

		expect(await store.takeCode('code-1')).toBeNull()
	})

	it('remembers a sign-out under the digest of the token hash', async () => {
		const { repository, store } = recordingRepository({
			exists: true,
		})
		const expiresAt = Date.now() + 60_000

		await store.revokeRefreshToken({
			expires_at: expiresAt,
			token_hash: 'token-hash-1',
		})

		expect(repository.upsert).toHaveBeenCalledWith(
			expect.objectContaining({
				data: expect.objectContaining({
					kind: 'revoked_refresh_token',
					oauth_store_record_id: `revoked_refresh_token:${digest('token-hash-1')}`,
					payload: {
						expires_at: expiresAt,
					},
				}),
			}),
		)
		expect(await store.isRefreshTokenRevoked('token-hash-1')).toBe(true)
		expect(whereOf(repository.exists.mock.calls[0])).toEqual({
			and: [
				{
					eq: [
						'oauth_store_record_id',
						`revoked_refresh_token:${digest('token-hash-1')}`,
					],
				},
				{
					gt: [
						'expires_at',
						expect.any(Date),
					],
				},
			],
		})
	})

	it('repeats the sweep until a batch comes back short', async () => {
		const { repository, store } = recordingRepository()
		const fullBatch = Array.from(
			{
				length: OAUTH_STORE_SWEEP_BATCH_SIZE,
			},
			() => ({}),
		)

		repository.deleteMany
			.mockResolvedValueOnce(fullBatch)
			.mockResolvedValueOnce(fullBatch)
			.mockResolvedValueOnce([
				{},
				{},
			])

		expect(await store.deleteExpired()).toBe(
			OAUTH_STORE_SWEEP_BATCH_SIZE * 2 + 2,
		)
		expect(repository.deleteMany).toHaveBeenCalledTimes(3)
	})

	it('propagates a database failure', async () => {
		const { repository, store } = recordingRepository()

		repository.exists.mockRejectedValueOnce(new Error('connection refused'))

		await expect(store.isRefreshTokenRevoked('token-hash-1')).rejects.toThrow(
			'connection refused',
		)
	})
})

describe('oauthStoreTables', () => {
	it('declares oauth_store_record, its five columns plus is_test, and the expires_at index', () => {
		const declared = oauthStoreTables(createSchemaBuilder())
		const config = getTableConfig(
			materializeSchema(declared).oauth_store_record,
		)

		expect(Object.keys(declared)).toEqual([
			OAUTH_STORE_RECORD_TABLE,
		])
		expect(config.columns.map((column) => column.name).sort()).toEqual([
			'created_at',
			'expires_at',
			'is_test',
			'kind',
			'oauth_store_record_id',
			'payload',
		])
		expect(config.indexes.map((index) => index.config.name)).toEqual([
			'oauth_store_record_expires_at_index',
		])
	})
})
