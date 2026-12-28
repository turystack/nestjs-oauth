import { createHash } from 'node:crypto'

import { Injectable } from '@nestjs/common'
import { InjectRepository } from '@turystack/nestjs-database'

import type {
	OAuthAuthorizationCode,
	OAuthCodeStore,
	OAuthRevokedRefreshToken,
	OAuthTransaction,
} from '@/oauth.types.js'

import {
	OAUTH_STORE_RECORD_TABLE,
	type OAuthStoreRecordKind,
} from '@/store/postgresql-code-store.schema.js'

/** Expired rows one write sweeps; `deleteExpired` repeats it until none is left. */
export const OAUTH_STORE_SWEEP_BATCH_SIZE = 100

type StoreRecordRow = {
	created_at: Date
	expires_at: Date
	kind: OAuthStoreRecordKind
	oauth_store_record_id: string
	payload: unknown
}

type StoreRecordColumns = Record<keyof StoreRecordRow, unknown>

type SqlTemplate = {
	(strings: TemplateStringsArray, ...values: unknown[]): unknown
	identifier(name: string): unknown
}

/** The operators the repository hands a `where` callback, as far as this store uses them. */
type StoreRecordOperators = {
	and(...conditions: unknown[]): unknown
	eq(column: unknown, value: unknown): unknown
	gt(column: unknown, value: unknown): unknown
	sql: SqlTemplate
}

type StoreRecordWhere = (
	fields: StoreRecordColumns,
	operators: StoreRecordOperators,
) => unknown

/**
 * The repository of `oauth_store_record`, as far as this store uses it. The
 * lib cannot name `Repository<'oauth_store_record'>`: that type comes from the
 * project's schema.
 */
type StoreRecordRepository = {
	deleteMany(options: {
		where: StoreRecordWhere
		returning?: Partial<Record<keyof StoreRecordRow, boolean>>
	}): Promise<unknown[]>
	exists(options: { where: StoreRecordWhere }): Promise<boolean>
	findFirst(options: {
		columns?: Partial<Record<keyof StoreRecordRow, boolean>>
		where: StoreRecordWhere
	}): Promise<unknown>
	updateMany(options: {
		data: Pick<StoreRecordRow, 'payload'>
		returning?: Partial<Record<keyof StoreRecordRow, boolean>>
		where: StoreRecordWhere
	}): Promise<unknown[]>
	upsert(options: {
		data: StoreRecordRow | Omit<StoreRecordRow, 'created_at'>
		target: (keyof StoreRecordRow)[]
	}): Promise<unknown>
}

/**
 * The store for more than one API process with no Redis: transactions, codes
 * and signed-out refresh tokens as rows of `oauth_store_record`, a table the
 * project declares with `oauthStoreTables(schema)`. Through the repository of
 * `@turystack/nestjs-database`, so a call made inside a `@Transactional`
 * operation runs on its transaction.
 *
 * - **Expiry.** Every read filters `expires_at > now`: an expired row is
 *   never returned, whether or not it was swept yet. Saving a record already
 *   past its expiry removes the row it replaces, as Redis does.
 * - **Single use.** `takeCode` and `takeTransaction` are one
 *   `DELETE … RETURNING`: of two tasks redeeming the same one at once,
 *   Postgres lets exactly one delete the row and the other finds nothing.
 *   `updateTransaction` is an `UPDATE`, so it never brings back a row taken.
 * - **Cleanup.** Every write first deletes up to
 *   `OAUTH_STORE_SWEEP_BATCH_SIZE` expired rows, skipping rows another
 *   transaction holds (`FOR UPDATE SKIP LOCKED`), so a sweep never waits.
 *   Inside a `@Transactional` operation the swept rows stay locked until its
 *   commit, like any delete. `deleteExpired()` empties every expired row, for
 *   a job.
 * - **Keys.** A row's key is a SHA-256 of the id, the code or the token hash,
 *   never the value.
 *
 * "Now" is this process's clock — the clock the service stamped `expires_at`
 * with. A database failure propagates: the request fails, never open.
 */
@Injectable()
export class PostgresqlOAuthCodeStore implements OAuthCodeStore {
	constructor(
		@InjectRepository(OAUTH_STORE_RECORD_TABLE)
		private readonly oauthStoreRecordRepository: StoreRecordRepository,
	) {}

	async saveTransaction(transaction: OAuthTransaction): Promise<void> {
		await this.write('transaction', transaction.id, transaction)
	}

	async readTransaction(id: string): Promise<OAuthTransaction | null> {
		const row = (await this.oauthStoreRecordRepository.findFirst({
			columns: {
				payload: true,
			},
			where: this.unexpired('transaction', id),
		})) as Pick<StoreRecordRow, 'payload'> | undefined

		return row ? (row.payload as OAuthTransaction) : null
	}

	async updateTransaction(transaction: OAuthTransaction): Promise<boolean> {
		const updated = await this.oauthStoreRecordRepository.updateMany({
			data: {
				payload: transaction,
			},
			returning: {
				oauth_store_record_id: true,
			},
			where: this.unexpired('transaction', transaction.id),
		})

		return updated.length > 0
	}

	async takeTransaction(id: string): Promise<OAuthTransaction | null> {
		return this.take<OAuthTransaction>('transaction', id)
	}

	async saveCode(code: OAuthAuthorizationCode): Promise<void> {
		await this.write('authorization_code', code.code, code)
	}

	async takeCode(code: string): Promise<OAuthAuthorizationCode | null> {
		return this.take<OAuthAuthorizationCode>('authorization_code', code)
	}

	async revokeRefreshToken(
		revocation: OAuthRevokedRefreshToken,
	): Promise<void> {
		await this.write('revoked_refresh_token', revocation.token_hash, {
			expires_at: revocation.expires_at,
		})
	}

	async isRefreshTokenRevoked(token_hash: string): Promise<boolean> {
		return this.oauthStoreRecordRepository.exists({
			where: this.unexpired('revoked_refresh_token', token_hash),
		})
	}

	/**
	 * Deletes every expired row, in batches that skip rows another transaction
	 * holds, and answers how many it deleted. Writes already sweep; this is for
	 * a scheduled job on a table nobody writes to for a while.
	 */
	async deleteExpired(): Promise<number> {
		let deleted = 0
		let batch: number

		do {
			batch = await this.sweep()
			deleted += batch
		} while (batch === OAUTH_STORE_SWEEP_BATCH_SIZE)

		return deleted
	}

	/**
	 * Writes the record to expire at its own `expires_at`. An instant already
	 * past removes the row instead, an earlier version with it.
	 */
	private async write(
		kind: OAuthStoreRecordKind,
		identifier: string,
		payload: {
			expires_at: number
		},
	): Promise<void> {
		await this.sweep()

		if (payload.expires_at <= Date.now()) {
			await this.remove(kind, identifier)

			return
		}

		await this.oauthStoreRecordRepository.upsert({
			data: {
				expires_at: new Date(payload.expires_at),
				kind,
				oauth_store_record_id: this.key(kind, identifier),
				payload,
			},
			target: [
				'oauth_store_record_id',
			],
		})
	}

	private async take<StoredRecord>(
		kind: OAuthStoreRecordKind,
		identifier: string,
	): Promise<StoredRecord | null> {
		// Deleted whether or not it is still valid: an expired record left in the
		// table is a value someone can keep probing.
		const [row] = (await this.oauthStoreRecordRepository.deleteMany({
			returning: {
				expires_at: true,
				payload: true,
			},
			where: this.byKey(kind, identifier),
		})) as Pick<StoreRecordRow, 'expires_at' | 'payload'>[]

		if (!row || row.expires_at.getTime() <= Date.now()) {
			return null
		}

		return row.payload as StoredRecord
	}

	private async remove(
		kind: OAuthStoreRecordKind,
		identifier: string,
	): Promise<void> {
		await this.oauthStoreRecordRepository.deleteMany({
			returning: {
				oauth_store_record_id: true,
			},
			where: this.byKey(kind, identifier),
		})
	}

	/** One batch of expired rows, none another transaction holds. */
	private async sweep(): Promise<number> {
		const now = new Date()
		const deleted = await this.oauthStoreRecordRepository.deleteMany({
			returning: {
				oauth_store_record_id: true,
			},
			where: (fields, { sql }) =>
				sql`${fields.oauth_store_record_id} in (select candidate.oauth_store_record_id from ${sql.identifier(OAUTH_STORE_RECORD_TABLE)} as candidate where candidate.expires_at <= ${now} order by candidate.expires_at limit ${OAUTH_STORE_SWEEP_BATCH_SIZE} for update skip locked)`,
		})

		return deleted.length
	}

	private byKey(
		kind: OAuthStoreRecordKind,
		identifier: string,
	): StoreRecordWhere {
		const key = this.key(kind, identifier)

		return (fields, { eq }) => eq(fields.oauth_store_record_id, key)
	}

	private unexpired(
		kind: OAuthStoreRecordKind,
		identifier: string,
	): StoreRecordWhere {
		const key = this.key(kind, identifier)
		const now = new Date()

		return (fields, { and, eq, gt }) =>
			and(eq(fields.oauth_store_record_id, key), gt(fields.expires_at, now))
	}

	private key(kind: OAuthStoreRecordKind, identifier: string): string {
		const digest = createHash('sha256').update(identifier).digest('hex')

		return `${kind}:${digest}`
	}
}
