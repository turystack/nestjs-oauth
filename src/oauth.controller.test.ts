import { randomBytes } from 'node:crypto'

import { AccessTokenService } from '@turystack/nestjs-access'
import { beforeEach, describe, expect, it, vi } from 'vitest'

import { OAuthController } from '@/oauth.controller.js'
import { OAuthService, OAuthSessionService } from '@/oauth.service.js'
import type {
	OAuthAuthorizationCompletion,
	OAuthIdentificationStep,
	OAuthOptions,
} from '@/oauth.types.js'
import { deriveChallenge } from '@/pkce.js'

import {
	OAuthInvalidGrantException,
	OAuthInvalidRequestException,
} from '@/exceptions/oauth.exceptions.js'
import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

const REDIRECT_URI = 'https://app.example.com/callback'

const OPTIONS: OAuthOptions = {
	clients: [
		{
			id: 'web',
			redirectUris: [
				REDIRECT_URI,
			],
		},
	],
	cookie: {
		secure: false,
	},
	signInUrl: 'https://auth.example.com/',
}

/** The URL of a sign-in that ends, or goes on, in the browser. */
function urlOf(next: OAuthAuthorizationCompletion | OAuthIdentificationStep) {
	if (next.type !== 'redirect') {
		throw new Error(`expected a redirect, got ${next.type}`)
	}

	return next.url
}

function createResponse() {
	const headers = new Map<string, string | string[]>()
	const response = {
		getHeader: (name: string) => headers.get(name),
		redirect: vi.fn(),
		send: vi.fn(),
		setHeader: (name: string, value: string | string[]) => {
			headers.set(name, value)
		},
		status: vi.fn(),
		written: () => (headers.get('Set-Cookie') as string[]) ?? [],
	}

	response.status.mockReturnValue(response)

	return response
}

/** The refresh cookie a response set, as the browser would send it back. */
function refreshCookieOf(written: string[]): string {
	const value = written
		.map((cookie) => /^refresh=([^;]*)/u.exec(cookie)?.[1])
		.find(Boolean)

	return decodeURIComponent(value ?? '')
}

/**
 * The HTTP surface over the real service and the real token service: what a
 * route reads from the request, and what it writes to the browser.
 */
describe('OAuthController', () => {
	let tokens: AccessTokenService
	let oauth: OAuthService
	let controller: OAuthController

	beforeEach(() => {
		tokens = new AccessTokenService({
			permissions: {},
			secret: 'a-secret-long-enough-for-hs256-signing',
		})
		oauth = new OAuthService(OPTIONS, new MemoryOAuthCodeStore(), tokens)
		controller = new OAuthController(OPTIONS, oauth)
	})

	async function startAuthorization(
		extra: Record<string, string> = {},
	): Promise<string> {
		const response = createResponse()

		await controller.authorize(
			{
				client_id: 'web',
				code_challenge: deriveChallenge(verifier),
				code_challenge_method: 'S256',
				redirect_uri: REDIRECT_URI,
				...extra,
			},
			response,
		)

		const target = new URL(response.redirect.mock.calls[0]?.[0] as string)

		return target.searchParams.get('transaction_id') as string
	}

	const verifier = randomBytes(32).toString('base64url')

	it('sends the browser to the sign-in application', async () => {
		expect(await startAuthorization()).toEqual(expect.any(String))
	})

	async function signIn() {
		const transactionId = await startAuthorization()
		const back = new URL(
			urlOf(await oauth.completeAuthorization(transactionId, 'user-1')),
		)
		const response = createResponse()
		const answer = await controller.token(
			{
				client_id: 'web',
				code: back.searchParams.get('code') as string,
				code_verifier: verifier,
				redirect_uri: REDIRECT_URI,
			},
			{
				headers: {
					'user-agent': 'vitest',
				},
			},
			response,
		)

		return {
			answer,
			cacheControl: response.getHeader('Cache-Control'),
			refresh: refreshCookieOf(response.written()),
			written: response.written(),
		}
	}

	it('delivers the session as cookies and tells the page only when it ends', async () => {
		const { answer, cacheControl, refresh, written } = await signIn()

		expect(Object.keys(answer)).toEqual([
			'expires_at',
		])
		expect(written).toHaveLength(2)
		expect(refresh).not.toBe('')
		expect(cacheControl).toBe('no-store')
	})

	it('refreshes the session the refresh cookie carries', async () => {
		const { refresh } = await signIn()
		const response = createResponse()

		await controller.refresh(
			{},
			{
				headers: {
					cookie: `refresh=${encodeURIComponent(refresh)}`,
				},
			},
			response,
		)

		expect(response.written()).toHaveLength(2)
	})

	it('refuses a refresh with no cookie as invalid_grant', async () => {
		await expect(
			controller.refresh({}, {}, createResponse()),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
	})

	/**
	 * The point of signing out on the server: the cookie a copy was taken of
	 * stops refreshing, and the route says so with the grant error.
	 */
	it('refuses a signed-out refresh cookie as invalid_grant, writing no cookie', async () => {
		const { refresh } = await signIn()

		await new OAuthSessionService(OPTIONS, oauth).signOut(
			{
				cookies: {
					refresh,
				},
			},
			createResponse(),
		)

		const response = createResponse()

		await expect(
			controller.refresh(
				{},
				{
					cookies: {
						refresh,
					},
				},
				response,
			),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
		expect(response.written()).toEqual([])
	})
})

/**
 * Two apps of one API share its host: with one pair of cookies, signing in to
 * the second overwrote the first's session. Per client, each app keeps its own.
 */
describe('OAuthController, cookies per client', () => {
	const options: OAuthOptions = {
		...OPTIONS,
		clients: [
			{
				id: 'console',
				redirectUris: [
					REDIRECT_URI,
				],
			},
			{
				id: 'checkout',
				redirectUris: [
					REDIRECT_URI,
				],
			},
		],
		cookie: {
			perClient: true,
			secure: false,
		},
	}
	const verifier = randomBytes(32).toString('base64url')
	const names = (written: string[]) =>
		written.map((cookie) => cookie.slice(0, cookie.indexOf('=')))
	const cookieValue = (written: string[], name: string) =>
		decodeURIComponent(
			written
				.map((cookie) => new RegExp(`^${name}=([^;]*)`, 'u').exec(cookie)?.[1])
				.find(Boolean) ?? '',
		)

	let oauth: OAuthService
	let controller: OAuthController

	beforeEach(() => {
		oauth = new OAuthService(
			options,
			new MemoryOAuthCodeStore(),
			new AccessTokenService({
				permissions: {},
				secret: 'a-secret-long-enough-for-hs256-signing',
			}),
		)
		controller = new OAuthController(options, oauth)
	})

	async function signIn(
		client: string,
		user = `user-${client}`,
	): Promise<string[]> {
		const started = createResponse()

		await controller.authorize(
			{
				client_id: client,
				code_challenge: deriveChallenge(verifier),
				code_challenge_method: 'S256',
				redirect_uri: REDIRECT_URI,
			},
			started,
		)

		const transactionId = new URL(
			started.redirect.mock.calls[0]?.[0] as string,
		).searchParams.get('transaction_id') as string
		const back = new URL(
			urlOf(await oauth.completeAuthorization(transactionId, user)),
		)
		const response = createResponse()

		await controller.token(
			{
				client_id: client,
				code: back.searchParams.get('code') as string,
				code_verifier: verifier,
				redirect_uri: REDIRECT_URI,
			},
			{},
			response,
		)

		return response.written()
	}

	it("writes the pair of the client it exchanges for, so one app's sign-in leaves the other's alone", async () => {
		expect(names(await signIn('console'))).toEqual([
			'session_console',
			'refresh_console',
		])
		expect(names(await signIn('checkout'))).toEqual([
			'session_checkout',
			'refresh_checkout',
		])
	})

	it('renews the pair of the client it is asked for, and nothing without one', async () => {
		const written = await signIn('checkout')
		const refresh = cookieValue(written, 'refresh_checkout')
		const response = createResponse()

		await controller.refresh(
			{
				client_id: 'checkout',
			},
			{
				cookies: {
					refresh_checkout: refresh,
				},
			},
			response,
		)

		expect(names(response.written())).toEqual([
			'session_checkout',
			'refresh_checkout',
		])
		await expect(
			controller.refresh(
				{},
				{
					cookies: {
						refresh_checkout: refresh,
					},
				},
				createResponse(),
			),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
	})

	it("signs out of one client only: its pair expires, the other's stays", async () => {
		const consoleCookies = await signIn('console')
		const checkoutCookies = await signIn('checkout')
		const response = createResponse()

		await new OAuthSessionService(options, oauth).signOut(
			{
				cookies: {
					refresh_checkout: cookieValue(checkoutCookies, 'refresh_checkout'),
					refresh_console: cookieValue(consoleCookies, 'refresh_console'),
				},
			},
			response,
			'checkout',
		)

		expect(names(response.written())).toEqual([
			'session_checkout',
			'refresh_checkout',
		])

		const renewed = createResponse()

		await controller.refresh(
			{
				client_id: 'console',
			},
			{
				cookies: {
					refresh_console: cookieValue(consoleCookies, 'refresh_console'),
				},
			},
			renewed,
		)

		expect(names(renewed.written())).toEqual([
			'session_console',
			'refresh_console',
		])
	})

	it('M1: refuses a refresh that names no client, though the shared refresh cookie from before is there', async () => {
		const legacy = cookieValue(await signIn('console'), 'refresh_console')
		const response = createResponse()

		await expect(
			controller.refresh(
				{},
				{
					cookies: {
						refresh: legacy,
					},
				},
				response,
			),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
		expect(response.written()).toEqual([])
	})

	it('M2: refuses a client the server does not register', async () => {
		const refresh = cookieValue(await signIn('console'), 'refresh_console')

		await expect(
			controller.refresh(
				{
					client_id: 'ghost',
				},
				{
					cookies: {
						refresh_ghost: refresh,
					},
				},
				createResponse(),
			),
		).rejects.toBeInstanceOf(OAuthInvalidGrantException)
	})

	it('L4: retires the shared pair from before at the exchange: revoked, and both cookies expired', async () => {
		const legacy = cookieValue(await signIn('console'), 'refresh_console')
		const response = createResponse()
		const started = createResponse()

		await controller.authorize(
			{
				client_id: 'checkout',
				code_challenge: deriveChallenge(verifier),
				code_challenge_method: 'S256',
				redirect_uri: REDIRECT_URI,
			},
			started,
		)

		const transactionId = new URL(
			started.redirect.mock.calls[0]?.[0] as string,
		).searchParams.get('transaction_id') as string
		const back = new URL(
			urlOf(await oauth.completeAuthorization(transactionId, 'user-checkout')),
		)

		await controller.token(
			{
				client_id: 'checkout',
				code: back.searchParams.get('code') as string,
				code_verifier: verifier,
				redirect_uri: REDIRECT_URI,
			},
			{
				cookies: {
					refresh: legacy,
				},
			},
			response,
		)

		expect(names(response.written())).toEqual([
			'session_checkout',
			'refresh_checkout',
			'session',
			'refresh',
		])
		expect(
			response
				.written()
				.filter((cookie) => /^(?:session|refresh)=;/u.test(cookie)),
		).toHaveLength(2)
		await expect(oauth.refresh(legacy)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)
	})

	it('L4: retires the shared pair from before at a sign-out too', async () => {
		const legacy = cookieValue(await signIn('console'), 'refresh_console')
		const response = createResponse()

		await new OAuthSessionService(options, oauth).signOut(
			{
				cookies: {
					refresh: legacy,
				},
			},
			response,
			'checkout',
		)

		expect(names(response.written())).toEqual([
			'session_checkout',
			'refresh_checkout',
			'session',
			'refresh',
		])
		await expect(oauth.refresh(legacy)).rejects.toBeInstanceOf(
			OAuthInvalidGrantException,
		)
	})

	it('3: answers a client_id that is empty, blank or no cookie name with a validation error, never invalid_grant', async () => {
		for (const client_id of [
			'',
			' ',
			'Console',
		]) {
			await expect(
				controller.refresh(
					{
						client_id,
					},
					{},
					createResponse(),
				),
			).rejects.toBeInstanceOf(OAuthInvalidRequestException)
		}
	})

	it('1: refuses a sign-out that names no client, or one no cookie name can hold, with a clear 400', async () => {
		const service = new OAuthSessionService(options, oauth)

		await expect(service.signOut({}, createResponse())).rejects.toBeInstanceOf(
			OAuthInvalidRequestException,
		)
		await expect(
			service.signOut({}, createResponse(), []),
		).rejects.toBeInstanceOf(OAuthInvalidRequestException)
		await expect(
			service.signOut({}, createResponse(), 'Console'),
		).rejects.toBeInstanceOf(OAuthInvalidRequestException)
	})
})
