import type { ExecutionContext } from '@nestjs/common'
import { describe, expect, it, vi } from 'vitest'

import { OAuthNativeTransactionGuard } from '@/oauth.native-transaction.guard.js'
import { providerNonceOf } from '@/oauth.provider-nonce.js'
import type { OAuthOptions, OAuthTransaction } from '@/oauth.types.js'

import { transactionNonceOf } from '@/contract/index.js'
import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

const EXPIRES_AT = Date.parse('2100-01-01T00:00:00.000Z')

const APP: OAuthTransaction = {
	client_id: 'member_app',
	expires_at: EXPIRES_AT,
	flow: 'session',
	id: 'app-transaction',
}

const BROWSER: OAuthTransaction = {
	client_id: 'console',
	code_challenge: 'challenge',
	expires_at: EXPIRES_AT,
	flow: 'redirect',
	id: 'browser-transaction',
	redirect_uri: 'https://console.example.com/callback',
}

const FROM_PAGE = {
	origin: 'https://auth.example.com',
}

async function setUp(options: Partial<OAuthOptions> = {}, type = 'http') {
	const store = new MemoryOAuthCodeStore()

	await store.saveTransaction(APP)
	await store.saveTransaction(BROWSER)

	const read = vi.spyOn(store, 'readTransaction')
	const guard = new OAuthNativeTransactionGuard(
		{
			clients: [],
			signInUrl: 'https://auth.example.com',
			...options,
		},
		store,
	)

	return {
		ask: (request: Record<string, unknown>) =>
			guard.canActivate({
				getType: () => type,
				switchToHttp: () => ({
					getRequest: () => request,
				}),
			} as unknown as ExecutionContext),
		read,
	}
}

const named = (id: unknown) => ({
	transaction_id: id,
})

describe('OAuthNativeTransactionGuard', () => {
	it.each([
		[
			'in the body',
			{
				body: named(APP.id),
			},
		],
		[
			'in the query',
			{
				query: named(APP.id),
			},
		],
		[
			"in the query, behind a browser's own in the body",
			{
				body: named(BROWSER.id),
				query: named(APP.id),
			},
		],
		[
			'in a repeated query parameter',
			{
				query: named([
					BROWSER.id,
					APP.id,
				]),
			},
		],
	])(
		"refuses a page that names an app's transaction %s",
		async (_, request) => {
			const { ask } = await setUp()

			await expect(
				ask({
					...request,
					headers: FROM_PAGE,
				}),
			).rejects.toMatchObject({
				code: 'oauth.invalid_grant',
			})
		},
	)

	it('refuses the opaque origin of a sandboxed page as any other', async () => {
		const { ask } = await setUp()

		await expect(
			ask({
				body: named(APP.id),
				headers: {
					origin: 'null',
				},
			}),
		).rejects.toMatchObject({
			code: 'oauth.invalid_grant',
		})
	})

	it('lets the app itself through, which sends no Origin', async () => {
		const { ask, read } = await setUp()

		await expect(
			ask({
				body: named(APP.id),
				headers: {},
			}),
		).resolves.toBe(true)
		expect(read).not.toHaveBeenCalled()
	})

	it.each([
		[
			'its own transaction',
			named(BROWSER.id),
		],
		[
			'an unknown one',
			named('unknown'),
		],
		[
			'one that is not a string',
			named(42),
		],
		[
			'no transaction',
			undefined,
		],
	])('lets a page with %s through', async (_, body) => {
		const { ask } = await setUp()

		await expect(
			ask({
				body,
				headers: FROM_PAGE,
			}),
		).resolves.toBe(true)
	})

	it('lets every request through when the option turns it off', async () => {
		const { ask } = await setUp({
			allowNativeTransactionInBrowser: true,
		})

		await expect(
			ask({
				body: named(APP.id),
				headers: FROM_PAGE,
			}),
		).resolves.toBe(true)
	})

	it('leaves what is not HTTP alone', async () => {
		const { ask } = await setUp({}, 'rpc')

		await expect(
			ask({
				body: named(APP.id),
				headers: FROM_PAGE,
			}),
		).resolves.toBe(true)
	})
})

describe('providerNonceOf', () => {
	it('is the nonce the page asked the provider for', async () => {
		await expect(providerNonceOf(BROWSER)).resolves.toBe(
			await transactionNonceOf(BROWSER.id),
		)
	})

	it('asks for none in a sign-in an app started', async () => {
		await expect(providerNonceOf(APP)).resolves.toBeUndefined()
	})
})
