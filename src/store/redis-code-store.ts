import { createHash } from 'node:crypto'

import { Inject, Injectable } from '@nestjs/common'
import { CACHE_ADAPTER_REDIS } from '@turystack/nestjs-cache'
import type { Redis } from 'ioredis'

import type {
	OAuthAuthorizationCode,
	OAuthCodeStore,
	OAuthRevokedRefreshToken,
	OAuthTransaction,
} from '@/oauth.types.js'

/** Every key this store writes starts with it. */
export const OAUTH_REDIS_KEY_PREFIX = 'oauth'

/**
 * The store for more than one API process: transactions, codes and signed-out
 * refresh tokens in the Redis `CacheModule` already connects to
 * (`CACHE_ADAPTER_REDIS`), so `/authorize` on one task and `/token` on another
 * read the same records.
 *
 * - Each record expires in Redis at its own `expires_at` (`PXAT`): nothing to
 *   sweep, and nothing outlives its expiry. A read checks `expires_at` too, so
 *   a clock that runs behind on the Redis host never extends a record.
 * - A code and a transaction are taken with `GETDEL`: of two tasks redeeming
 *   the same one at once, exactly one gets it. A pending transaction is
 *   updated with `XX`, so a write never brings back one already taken.
 * - Keys carry a SHA-256 of the id, the code and the token hash, never the
 *   value: whoever reads the keyspace cannot replay what it lists.
 *
 * It uses the raw client, not `CacheService`, which has no `GETDEL` and no
 * expiry at an instant.
 */
@Injectable()
export class RedisOAuthCodeStore implements OAuthCodeStore {
	constructor(
		@Inject(CACHE_ADAPTER_REDIS)
		private readonly redisClient: Redis,
	) {
		// `CacheModule` provides `null` for the adapter not in use, and Redis is
		// not its default.
		if (redisClient === null) {
			throw new Error(
				"[RedisOAuthCodeStore] CacheModule runs on another adapter; register it with adapter: 'redis'",
			)
		}
	}

	async saveTransaction(transaction: OAuthTransaction): Promise<void> {
		await this.write(
			this.key('transaction', transaction.id),
			JSON.stringify(transaction),
			transaction.expires_at,
		)
	}

	async readTransaction(id: string): Promise<OAuthTransaction | null> {
		const stored = await this.redisClient.get(this.key('transaction', id))

		return this.unexpired<OAuthTransaction>(stored)
	}

	async updateTransaction(transaction: OAuthTransaction): Promise<boolean> {
		const written = await this.redisClient.set(
			this.key('transaction', transaction.id),
			JSON.stringify(transaction),
			'PXAT',
			transaction.expires_at,
			'XX',
		)

		return written !== null
	}

	async takeTransaction(id: string): Promise<OAuthTransaction | null> {
		const stored = await this.redisClient.getdel(this.key('transaction', id))

		return this.unexpired<OAuthTransaction>(stored)
	}

	async saveCode(code: OAuthAuthorizationCode): Promise<void> {
		await this.write(
			this.key('code', code.code),
			JSON.stringify(code),
			code.expires_at,
		)
	}

	async takeCode(code: string): Promise<OAuthAuthorizationCode | null> {
		const stored = await this.redisClient.getdel(this.key('code', code))

		return this.unexpired<OAuthAuthorizationCode>(stored)
	}

	async revokeRefreshToken(
		revocation: OAuthRevokedRefreshToken,
	): Promise<void> {
		await this.write(
			this.key('revoked', revocation.token_hash),
			String(revocation.expires_at),
			revocation.expires_at,
		)
	}

	async isRefreshTokenRevoked(token_hash: string): Promise<boolean> {
		const stored = await this.redisClient.get(this.key('revoked', token_hash))

		if (stored === null) {
			return false
		}

		return Number(stored) > Date.now()
	}

	/**
	 * Writes `value` to expire at `expiresAt`. An instant already past removes
	 * the key: Redis expires it on the spot, an earlier version with it.
	 */
	private async write(
		key: string,
		value: string,
		expiresAt: number,
	): Promise<void> {
		await this.redisClient.set(key, value, 'PXAT', expiresAt)
	}

	private unexpired<
		StoredRecord extends {
			expires_at: number
		},
	>(stored: string | null): StoredRecord | null {
		if (stored === null) {
			return null
		}

		const record = JSON.parse(stored) as StoredRecord

		if (record.expires_at <= Date.now()) {
			return null
		}

		return record
	}

	private key(
		kind: 'code' | 'revoked' | 'transaction',
		identifier: string,
	): string {
		const digest = createHash('sha256').update(identifier).digest('hex')

		return `${OAUTH_REDIS_KEY_PREFIX}:${kind}:${digest}`
	}
}
