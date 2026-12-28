import { randomBytes } from 'node:crypto'

import {
	AccessTokenService,
	AccessUnauthorizedException,
} from '@turystack/nestjs-access'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { OAuthService } from '@/oauth.service.js'
import type {
	OAuthAuthorizationCompletion,
	OAuthIdentificationStep,
	OAuthSession,
} from '@/oauth.types.js'
import { deriveChallenge } from '@/pkce.js'

import { OAuthInvalidGrantException } from '@/exceptions/oauth.exceptions.js'
import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

const REDIRECT_URI = 'https://app.example.com/callback'

const verifier = randomBytes(32).toString('base64url')

/** The URL of a sign-in that ends, or goes on, in the browser. */
function urlOf(next: OAuthAuthorizationCompletion | OAuthIdentificationStep) {
	if (next.type !== 'redirect') {
		throw new Error(`expected a redirect, got ${next.type}`)
	}

	return next.url
}

/**
 * The service against the real `AccessTokenService`, with nothing mocked.
 *
 * The unit suite mocks the token service, and a mock only proves the contract
 * it was written against. When `@turystack/nestjs-access` moved to snake_case the
 * mocks kept answering `accessToken` and `userId`, the suite stayed green, and
 * every real session came back with `undefined` tokens — and every refresh
 * minted a token for no user and no workspace. This suite reads what the other
 * package actually returns.
 */
describe('OAuthService with the real AccessTokenService', () => {
	let tokens: AccessTokenService
	let service: OAuthService
	let store: MemoryOAuthCodeStore

	beforeEach(() => {
		tokens = new AccessTokenService({
			permissions: {},
			secret: 'a-secret-long-enough-for-hs256-signing',
		})
		store = new MemoryOAuthCodeStore()
		service = new OAuthService(
			{
				clients: [
					{
						id: 'web',
						redirectUris: [
							REDIRECT_URI,
						],
					},
				],
				signInUrl: 'https://auth.example.com/',
			},
			store,
			tokens,
		)
	})

	async function signIn(options?: { workspaceId?: string }) {
		const started = new URL(
			await service.authorize({
				client_id: 'web',
				code_challenge: deriveChallenge(verifier),
				code_challenge_method: 'S256',
				redirect_uri: REDIRECT_URI,
			}),
		)
		const back = new URL(
			urlOf(
				await service.completeAuthorization(
					started.searchParams.get('transaction_id') as string,
					'user-1',
					options,
				),
			),
		)

		return held(
			await service.exchangeCode({
				client_id: 'web',
				code: back.searchParams.get('code') as string,
				code_verifier: verifier,
				redirect_uri: REDIRECT_URI,
			}),
		)
	}

	/** Without a session ledger every session carries its refresh token. */
	function held(session: OAuthSession): Required<OAuthSession> {
		if (session.refresh_token === undefined) {
			throw new Error('a session without a ledger carries a refresh token')
		}

		return {
			...session,
			refresh_token: session.refresh_token,
		}
	}

	it('returns the tokens AccessTokenService minted, with a future expiry', async () => {
		const session = await signIn()

		expect(session.access_token).toEqual(expect.any(String))
		expect(session.refresh_token).toEqual(expect.any(String))
		expect(session.expires_at).toBeGreaterThan(Date.now())
	})

	it('mints the session for the user and workspace the sign-in completed for', async () => {
		const session = await signIn({
			workspaceId: 'ws-1',
		})

		await expect(
			tokens.verifyRefreshToken(session.refresh_token),
		).resolves.toEqual({
			user_id: 'user-1',
			workspace_id: 'ws-1',
		})
	})

	it('keeps the user and workspace across a refresh', async () => {
		const first = await signIn({
			workspaceId: 'ws-1',
		})
		const second = held(await service.refresh(first.refresh_token))

		await expect(
			tokens.verifyRefreshToken(second.refresh_token),
		).resolves.toEqual({
			user_id: 'user-1',
			workspace_id: 'ws-1',
		})
	})

	it('refuses to refresh a signed-out session with invalid_grant', async () => {
		const session = await signIn()

		await service.signOut(session.refresh_token)

		await expect(service.refresh(session.refresh_token)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)
	})

	/**
	 * The revocation is remembered until the instant the token would have died
	 * on its own — the JWT's `exp` — and not a moment longer.
	 */
	it("remembers the revocation until the token's own expiry", async () => {
		const session = await signIn()
		const revoke = vi.spyOn(store, 'revokeRefreshToken')
		const [, payload] = session.refresh_token.split('.')
		const { exp } = JSON.parse(
			Buffer.from(payload as string, 'base64url').toString('utf8'),
		) as {
			exp: number
		}

		await service.signOut(session.refresh_token)

		expect(revoke.mock.calls[0]?.[0].expires_at).toBe(exp * 1000)
	})

	/**
	 * The last base64url character of a 32-byte signature carries two unused
	 * bits, so it has respellings that still verify. A revocation keyed on the
	 * whole string would miss them; it is keyed on what the signature covers.
	 */
	it('refuses a respelled signature of a signed-out token', async () => {
		const session = await signIn()
		const alphabet =
			'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'
		const last = session.refresh_token.at(-1) as string
		const respelled = `${session.refresh_token.slice(0, -1)}${alphabet[alphabet.indexOf(last) ^ 1]}`

		expect(respelled).not.toBe(session.refresh_token)
		await expect(tokens.verifyRefreshToken(respelled)).resolves.toEqual({
			user_id: 'user-1',
		})

		await service.signOut(session.refresh_token)

		await expect(service.refresh(respelled)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)
	})

	it('signs out twice without failing, and the session stays ended', async () => {
		const session = await signIn()

		await service.signOut(session.refresh_token)
		await expect(
			service.signOut(session.refresh_token),
		).resolves.toBeUndefined()
		await expect(service.refresh(session.refresh_token)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)
	})

	it('still refuses a forged refresh token as unauthorized, not revoked', async () => {
		await service.signOut('not-a-token')

		await expect(service.refresh('not-a-token')).rejects.toBeInstanceOf(
			AccessUnauthorizedException,
		)
	})

	it('keeps an organization-only session organization-only across a refresh', async () => {
		const first = await signIn()
		const second = held(await service.refresh(first.refresh_token))

		await expect(
			tokens.verifyRefreshToken(second.refresh_token),
		).resolves.toEqual({
			user_id: 'user-1',
		})
	})
})
