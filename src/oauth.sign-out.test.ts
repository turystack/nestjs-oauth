import { AccessTokenService } from '@turystack/nestjs-access'
import { beforeEach, describe, expect, it } from 'vitest'

import { OAuthService, OAuthSessionService } from '@/oauth.service.js'
import type { OAuthOptions } from '@/oauth.types.js'

import { OAuthInvalidGrantException } from '@/exceptions/oauth.exceptions.js'
import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

function createResponse() {
	const headers = new Map<string, string | string[]>()

	return {
		getHeader: (name: string) => headers.get(name),
		setHeader: (name: string, value: string | string[]) => {
			headers.set(name, value)
		},
		written: () => (headers.get('Set-Cookie') as string[]) ?? [],
	}
}

/** Both cookies, expired: the browser is signed out whatever the server held. */
function expectBothExpired(
	written: string[],
	names: [
		string,
		string,
	],
) {
	expect(written).toHaveLength(2)
	expect(written.map((cookie) => cookie.split('=')[0])).toEqual(names)

	for (const cookie of written) {
		expect(cookie).toContain('Max-Age=0')
	}
}

/** Against the real token service: the revocation is proved by a refresh. */
describe('OAuthSessionService', () => {
	let tokens: AccessTokenService
	let oauth: OAuthService

	function sessions(options: Partial<OAuthOptions> = {}) {
		return new OAuthSessionService(
			{
				clients: [],
				signInUrl: 'https://auth.example.com/',
				...options,
			},
			oauth,
		)
	}

	beforeEach(() => {
		tokens = new AccessTokenService({
			permissions: {},
			secret: 'a-secret-long-enough-for-hs256-signing',
		})
		oauth = new OAuthService(
			{
				clients: [],
				signInUrl: 'https://auth.example.com/',
			},
			new MemoryOAuthCodeStore(),
			tokens,
		)
	})

	it('revokes the refresh cookie and expires both cookies', async () => {
		const pair = await tokens.issueTokens('user-1')
		const response = createResponse()

		await sessions().signOut(
			{
				headers: {
					cookie: `session=${pair.access_token}; refresh=${pair.refresh_token}`,
				},
			},
			response,
		)

		expectBothExpired(response.written(), [
			'session',
			'refresh',
		])
		await expect(oauth.refresh(pair.refresh_token)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)
	})

	it('reads the refresh cookie under the name the options give it', async () => {
		const pair = await tokens.issueTokens('user-1')
		const response = createResponse()

		await sessions({
			cookie: {
				accessName: 'acme_session',
				refreshName: 'acme_refresh',
			},
		}).signOut(
			{
				cookies: {
					acme_refresh: pair.refresh_token,
				},
			},
			response,
		)

		expectBothExpired(response.written(), [
			'acme_session',
			'acme_refresh',
		])
		await expect(oauth.refresh(pair.refresh_token)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)
	})

	it('expires the cookies even with no refresh cookie to revoke', async () => {
		const response = createResponse()

		await expect(sessions().signOut({}, response)).resolves.toBeUndefined()

		expectBothExpired(response.written(), [
			'session',
			'refresh',
		])
	})

	it('signs out twice without failing', async () => {
		const pair = await tokens.issueTokens('user-1')
		const request = {
			cookies: {
				refresh: pair.refresh_token,
			},
		}

		await sessions().signOut(request, createResponse())
		const second = createResponse()

		await expect(sessions().signOut(request, second)).resolves.toBeUndefined()
		expectBothExpired(second.written(), [
			'session',
			'refresh',
		])
	})
})
