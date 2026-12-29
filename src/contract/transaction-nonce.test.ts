import { createHash } from 'node:crypto'

import { describe, expect, it } from 'vitest'

import { transactionNonceOf } from '@/contract/transaction-nonce.js'

describe('transactionNonceOf', () => {
	it.each([
		'o8mCAJOW_dgXQdQCsaOQuGqAbrCSiQ93yQiLpBR824k',
		'transaction-1',
		'',
		'ação',
	])('is the base64url SHA-256 of %j', async (id) => {
		await expect(transactionNonceOf(id)).resolves.toBe(
			createHash('sha256').update(id).digest('base64url'),
		)
	})

	it('never carries the id itself', async () => {
		await expect(transactionNonceOf('transaction-1')).resolves.not.toContain(
			'transaction-1',
		)
	})
})
