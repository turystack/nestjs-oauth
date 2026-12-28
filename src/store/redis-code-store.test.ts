import { createHash } from 'node:crypto'

import type { Redis } from 'ioredis'
import { describe, expect, it, vi } from 'vitest'

import { RedisOAuthCodeStore } from '@/redis.js'

/**
 * The commands the store sends, against a client that records them. What
 * they mean on a real server — expiry, one winner per code — is proven in
 * `redis-code-store.e2e.test.ts`.
 */
function recordingClient(stored: string | null = null) {
	const client = {
		get: vi.fn(async () => stored),
		getdel: vi.fn(async () => stored),
		set: vi.fn(async (): Promise<string | null> => 'OK'),
	}

	return {
		client,
		store: new RedisOAuthCodeStore(client as unknown as Redis),
	}
}

const digest = (value: string) =>
	createHash('sha256').update(value).digest('hex')

describe('RedisOAuthCodeStore', () => {
	it('writes a transaction under the digest of its id, expiring at its expires_at', async () => {
		const { client, store } = recordingClient()
		const transaction = {
			client_id: 'web',
			code_challenge: 'challenge',
			expires_at: Date.now() + 60_000,
			flow: 'redirect' as const,
			id: 'transaction-1',
			redirect_uri: 'https://app.example.com/callback',
		}

		await store.saveTransaction(transaction)

		expect(client.set).toHaveBeenCalledWith(
			`oauth:transaction:${digest('transaction-1')}`,
			JSON.stringify(transaction),
			'PXAT',
			transaction.expires_at,
		)
	})

	it('takes a code with GETDEL, so it answers once', async () => {
		const { client, store } = recordingClient()

		expect(await store.takeCode('code-1')).toBeNull()
		expect(client.getdel).toHaveBeenCalledWith(`oauth:code:${digest('code-1')}`)
		expect(client.get).not.toHaveBeenCalled()
	})

	it('writes a code under its digest, expiring at its expires_at, and answers it back', async () => {
		const code = {
			client_id: 'web',
			code: 'code-1',
			code_challenge: 'challenge',
			expires_at: Date.now() + 60_000,
			redirect_uri: 'https://app.example.com/callback',
			user_id: 'usr_1',
		}
		const { client, store } = recordingClient(JSON.stringify(code))

		await store.saveCode(code)

		expect(client.set).toHaveBeenCalledWith(
			`oauth:code:${digest('code-1')}`,
			JSON.stringify(code),
			'PXAT',
			code.expires_at,
		)
		expect(await store.takeCode('code-1')).toEqual(code)
	})

	it('keeps a signed-out refresh token until its own expiry, under its digest', async () => {
		const { client, store } = recordingClient()
		const expiresAt = Date.now() + 60_000

		await store.revokeRefreshToken({
			expires_at: expiresAt,
			token_hash: 'hash',
		})

		expect(client.set).toHaveBeenCalledWith(
			`oauth:revoked:${digest('hash')}`,
			String(expiresAt),
			'PXAT',
			expiresAt,
		)
	})

	it('refuses a stored record whose expires_at already passed', async () => {
		const { store } = recordingClient(
			JSON.stringify({
				expires_at: Date.now() - 1,
				id: 'transaction-1',
			}),
		)

		expect(await store.readTransaction('transaction-1')).toBeNull()
	})

	it('answers revoked only until the token’s own expiry', async () => {
		expect(
			await recordingClient(
				String(Date.now() + 60_000),
			).store.isRefreshTokenRevoked('hash'),
		).toBe(true)
		expect(
			await recordingClient(String(Date.now() - 1)).store.isRefreshTokenRevoked(
				'hash',
			),
		).toBe(false)
		expect(await recordingClient().store.isRefreshTokenRevoked('hash')).toBe(
			false,
		)
	})

	it('takes a transaction with GETDEL, by the digest of its id', async () => {
		const { client, store } = recordingClient()

		expect(await store.takeTransaction('transaction-1')).toBeNull()
		expect(client.getdel).toHaveBeenCalledWith(
			`oauth:transaction:${digest('transaction-1')}`,
		)
		expect(client.get).not.toHaveBeenCalled()
	})

	it('updates a transaction only while its key exists', async () => {
		const { client, store } = recordingClient()
		const transaction = {
			client_id: 'member',
			expires_at: Date.now() + 60_000,
			flow: 'session' as const,
			id: 'transaction-1',
		}

		expect(await store.updateTransaction(transaction)).toBe(true)
		expect(client.set).toHaveBeenCalledWith(
			`oauth:transaction:${digest('transaction-1')}`,
			JSON.stringify(transaction),
			'PXAT',
			transaction.expires_at,
			'XX',
		)

		client.set.mockResolvedValueOnce(null)

		expect(await store.updateTransaction(transaction)).toBe(false)
	})

	it('refuses to be built on a CacheModule that runs on another adapter', () => {
		expect(() => new RedisOAuthCodeStore(null as unknown as Redis)).toThrow(
			"adapter: 'redis'",
		)
	})
})
