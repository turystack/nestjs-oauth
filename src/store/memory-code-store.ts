import { Injectable } from '@nestjs/common'

import type {
	OAuthAuthorizationCode,
	OAuthCodeStore,
	OAuthRevokedRefreshToken,
	OAuthTransaction,
} from '@/oauth.types.js'

/**
 * The default store: transactions, codes and signed-out refresh tokens in this
 * process's memory.
 *
 * It is correct for a single API process and wrong for two — a code issued by
 * one instance cannot be redeemed by another, and the symptom is a login that
 * fails for roughly half the users, intermittently. Anything running more than
 * one process passes `store: PostgresqlOAuthCodeStore` or
 * `store: RedisOAuthCodeStore`.
 *
 * Expiry is enforced on read as well as swept on write, because a store that
 * only sweeps grows without bound when nobody reads, and a store that only
 * checks on read hands out entries it should have forgotten.
 */
@Injectable()
export class MemoryOAuthCodeStore implements OAuthCodeStore {
	private readonly transactions = new Map<string, OAuthTransaction>()
	private readonly codes = new Map<string, OAuthAuthorizationCode>()
	/** Token hash → the instant the token would have expired on its own. */
	private readonly revoked = new Map<string, number>()

	async saveTransaction(transaction: OAuthTransaction): Promise<void> {
		this.sweep()
		this.transactions.set(transaction.id, transaction)
	}

	async readTransaction(id: string): Promise<OAuthTransaction | null> {
		const transaction = this.transactions.get(id)

		if (!transaction) {
			return null
		}

		const now = Date.now()

		if (transaction.expires_at <= now) {
			this.transactions.delete(id)

			return null
		}

		return transaction
	}

	async updateTransaction(transaction: OAuthTransaction): Promise<boolean> {
		// Read from the map, with no await before the write: a take in between
		// would be undone by it.
		const pending = this.transactions.get(transaction.id)
		const now = Date.now()

		if (!pending || pending.expires_at <= now) {
			return false
		}

		this.transactions.set(transaction.id, transaction)

		return true
	}

	async takeTransaction(id: string): Promise<OAuthTransaction | null> {
		const found = this.transactions.get(id)

		this.transactions.delete(id)

		if (!found) {
			return null
		}

		const now = Date.now()

		if (found.expires_at <= now) {
			return null
		}

		return found
	}

	async saveCode(code: OAuthAuthorizationCode): Promise<void> {
		this.sweep()
		this.codes.set(code.code, code)
	}

	async takeCode(code: string): Promise<OAuthAuthorizationCode | null> {
		const found = this.codes.get(code)

		// Deleted whether or not it is still valid: an expired code that stays
		// in the map is a value someone can keep probing.
		this.codes.delete(code)

		if (!found) {
			return null
		}

		const now = Date.now()

		if (found.expires_at <= now) {
			return null
		}

		return found
	}

	async revokeRefreshToken(
		revocation: OAuthRevokedRefreshToken,
	): Promise<void> {
		this.sweep()

		const now = Date.now()

		if (revocation.expires_at <= now) {
			return
		}

		this.revoked.set(revocation.token_hash, revocation.expires_at)
	}

	async isRefreshTokenRevoked(token_hash: string): Promise<boolean> {
		const expiresAt = this.revoked.get(token_hash)

		if (expiresAt === undefined) {
			return false
		}

		const now = Date.now()

		if (expiresAt <= now) {
			this.revoked.delete(token_hash)

			return false
		}

		return true
	}

	private sweep(): void {
		const now = Date.now()

		for (const [hash, expiresAt] of this.revoked) {
			if (expiresAt <= now) {
				this.revoked.delete(hash)
			}
		}

		for (const [id, transaction] of this.transactions) {
			if (transaction.expires_at <= now) {
				this.transactions.delete(id)
			}
		}

		for (const [value, code] of this.codes) {
			if (code.expires_at <= now) {
				this.codes.delete(value)
			}
		}
	}
}
