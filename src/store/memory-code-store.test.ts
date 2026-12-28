import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

import type {
	OAuthAuthorizationCode,
	OAuthRedirectTransaction,
} from '@/oauth.types.js'

import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

function transaction(overrides: Partial<OAuthRedirectTransaction> = {}) {
	return {
		client_id: 'web',
		code_challenge: 'challenge',
		expires_at: Date.now() + 60_000,
		flow: 'redirect',
		id: 'tx-1',
		redirect_uri: 'https://app.example.com/callback',
		...overrides,
	} satisfies OAuthRedirectTransaction
}

function code(overrides: Partial<OAuthAuthorizationCode> = {}) {
	return {
		client_id: 'web',
		code: 'code-1',
		code_challenge: 'challenge',
		expires_at: Date.now() + 60_000,
		redirect_uri: 'https://app.example.com/callback',
		user_id: 'user-1',
		...overrides,
	} satisfies OAuthAuthorizationCode
}

describe('MemoryOAuthCodeStore', () => {
	let store: MemoryOAuthCodeStore

	beforeEach(() => {
		vi.useFakeTimers()
		store = new MemoryOAuthCodeStore()
	})

	afterEach(() => {
		vi.useRealTimers()
	})

	it('reads a transaction back without consuming it', async () => {
		await store.saveTransaction(transaction())

		expect(await store.readTransaction('tx-1')).not.toBeNull()
		expect(await store.readTransaction('tx-1')).not.toBeNull()
	})

	it('forgets a transaction once it expires', async () => {
		await store.saveTransaction(transaction())

		vi.advanceTimersByTime(60_001)

		expect(await store.readTransaction('tx-1')).toBeNull()
	})

	it('answers a taken transaction exactly once, so one sign-in ends once', async () => {
		await store.saveTransaction(transaction())

		expect(await store.takeTransaction('tx-1')).toEqual(transaction())
		expect(await store.takeTransaction('tx-1')).toBeNull()
		expect(await store.readTransaction('tx-1')).toBeNull()
	})

	it('refuses to take a transaction that expired', async () => {
		await store.saveTransaction(transaction())

		vi.advanceTimersByTime(60_001)

		expect(await store.takeTransaction('tx-1')).toBeNull()
	})

	it('updates a pending transaction, and never brings back one that was taken or expired', async () => {
		const identified = transaction({
			user_id: 'user-1',
		})

		await store.saveTransaction(transaction())

		expect(await store.updateTransaction(identified)).toBe(true)
		expect(await store.takeTransaction('tx-1')).toEqual(identified)
		expect(await store.updateTransaction(identified)).toBe(false)
		expect(await store.readTransaction('tx-1')).toBeNull()

		await store.saveTransaction(transaction())
		vi.advanceTimersByTime(60_001)

		expect(await store.updateTransaction(identified)).toBe(false)
	})

	it('answers a code exactly once', async () => {
		await store.saveCode(code())

		expect(await store.takeCode('code-1')).not.toBeNull()
		expect(await store.takeCode('code-1')).toBeNull()
	})

	it('refuses an expired code and does not keep it around to probe', async () => {
		await store.saveCode(code())

		vi.advanceTimersByTime(60_001)

		expect(await store.takeCode('code-1')).toBeNull()
		expect(await store.takeCode('code-1')).toBeNull()
	})

	it('returns null for a code that never existed', async () => {
		expect(await store.takeCode('nothing')).toBeNull()
	})

	it('sweeps expired entries when something new is written', async () => {
		await store.saveCode(
			code({
				code: 'old',
			}),
		)
		await store.saveTransaction(
			transaction({
				id: 'old-tx',
			}),
		)

		vi.advanceTimersByTime(60_001)

		await store.saveCode(
			code({
				code: 'fresh',
				expires_at: Date.now() + 60_000,
			}),
		)

		expect(await store.takeCode('old')).toBeNull()
		expect(await store.readTransaction('old-tx')).toBeNull()
		expect(await store.takeCode('fresh')).not.toBeNull()
	})

	it('remembers a revoked refresh token until its own expiry, then forgets it', async () => {
		await store.revokeRefreshToken({
			expires_at: Date.now() + 60_000,
			token_hash: 'hash-1',
		})

		expect(await store.isRefreshTokenRevoked('hash-1')).toBe(true)
		expect(await store.isRefreshTokenRevoked('hash-2')).toBe(false)

		vi.advanceTimersByTime(60_001)

		expect(await store.isRefreshTokenRevoked('hash-1')).toBe(false)
	})

	it('revokes idempotently', async () => {
		const revocation = {
			expires_at: Date.now() + 60_000,
			token_hash: 'hash-1',
		}

		await store.revokeRefreshToken(revocation)
		await store.revokeRefreshToken(revocation)

		expect(await store.isRefreshTokenRevoked('hash-1')).toBe(true)
	})

	it('keeps nothing for a token that has already expired', async () => {
		await store.revokeRefreshToken({
			expires_at: Date.now() - 1,
			token_hash: 'dead',
		})

		expect(await store.isRefreshTokenRevoked('dead')).toBe(false)
	})

	it('sweeps expired revocations when something new is written', async () => {
		await store.revokeRefreshToken({
			expires_at: Date.now() + 60_000,
			token_hash: 'old',
		})

		vi.advanceTimersByTime(60_001)

		await store.saveCode(code())

		// Read through the map: the read path forgets on its own, so only the
		// size proves the write path swept.
		expect(
			(
				store as unknown as {
					revoked: Map<string, number>
				}
			).revoked.size,
		).toBe(0)
	})
})
