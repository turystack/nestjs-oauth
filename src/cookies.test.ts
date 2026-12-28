import { describe, expect, it } from 'vitest'

import {
	clearSessionCookies,
	legacyCookieNames,
	readCookie,
	serializeCookie,
	sessionCookieNames,
	writeSessionCookies,
} from '@/cookies.js'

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

describe('serializeCookie', () => {
	it('is always HttpOnly, because a readable session is a stealable one', () => {
		expect(
			serializeCookie('session', 'value', {
				maxAge: 60,
			}),
		).toContain('HttpOnly')
	})

	it('is Secure unless explicitly turned off for local HTTP', () => {
		expect(
			serializeCookie('session', 'value', {
				maxAge: 60,
			}),
		).toContain('Secure')
		expect(
			serializeCookie('session', 'value', {
				maxAge: 60,
				secure: false,
			}),
		).not.toContain('Secure')
	})

	it('defaults to SameSite=Lax, which survives the redirect back from sign-in', () => {
		expect(
			serializeCookie('session', 'value', {
				maxAge: 60,
			}),
		).toContain('SameSite=Lax')
	})

	it('encodes the value so a token never breaks the header', () => {
		expect(
			serializeCookie('session', 'a b;c', {
				maxAge: 60,
			}),
		).toContain('session=a%20b%3Bc')
	})

	it('never writes a negative Max-Age', () => {
		expect(
			serializeCookie('session', 'value', {
				maxAge: -10,
			}),
		).toContain('Max-Age=0')
	})

	it('carries the domain when one is configured', () => {
		expect(
			serializeCookie('session', 'value', {
				domain: '.example.com',
				maxAge: 60,
			}),
		).toContain('Domain=.example.com')
	})
})

describe('writeSessionCookies', () => {
	it('writes both cookies, the refresh one outliving the access one', () => {
		const response = createResponse()

		writeSessionCookies(
			response,
			{
				access_token: 'access',
				expires_at: Date.now() + 900_000,
				refresh_token: 'refresh',
			},
			{
				refreshMaxAge: 604_800,
			},
		)

		const [access, refresh] = response.written()

		expect(access).toContain('session=access')
		expect(refresh).toContain('refresh=refresh')
		// The access cookie dies with the token it carries; the refresh cookie is
		// what lets the session continue past that moment.
		expect(access).toMatch(/Max-Age=(?:900|89\d)\b/u)
		expect(refresh).toContain('Max-Age=604800')
	})

	it('honours custom cookie names', () => {
		const response = createResponse()

		writeSessionCookies(
			response,
			{
				access_token: 'access',
				expires_at: Date.now() + 1000,
				refresh_token: 'refresh',
			},
			{
				accessName: 'acme_session',
				refreshMaxAge: 10,
				refreshName: 'acme_refresh',
			},
		)

		expect(response.written()[0]).toContain('acme_session=')
		expect(response.written()[1]).toContain('acme_refresh=')
	})

	it('appends to cookies another handler already set', () => {
		const response = createResponse()
		response.setHeader('Set-Cookie', 'other=1')

		writeSessionCookies(
			response,
			{
				access_token: 'access',
				expires_at: Date.now() + 1000,
				refresh_token: 'refresh',
			},
			{
				refreshMaxAge: 10,
			},
		)

		expect(response.written()).toHaveLength(3)
		expect(response.written()[0]).toBe('other=1')
	})
})

describe('clearSessionCookies', () => {
	it('expires both cookies, so signing out reaches the browser', () => {
		const response = createResponse()

		clearSessionCookies(response, {})

		expect(response.written()).toHaveLength(2)

		for (const cookie of response.written()) {
			expect(cookie).toContain('Max-Age=0')
			expect(cookie).toContain('HttpOnly')
		}
	})
})

describe('readCookie', () => {
	it('reads what cookie-parser parsed when it ran', () => {
		expect(
			readCookie(
				{
					cookies: {
						refresh: 'abc',
					},
				},
				'refresh',
			),
		).toBe('abc')
	})

	it('reads the raw Cookie header when nothing parsed it', () => {
		expect(
			readCookie(
				{
					headers: {
						cookie: 'session=s; refresh=a%2Bb; other=1',
					},
				},
				'refresh',
			),
		).toBe('a+b')
	})

	it('answers undefined for a cookie whose escape is malformed', () => {
		expect(
			readCookie(
				{
					headers: {
						cookie: 'refresh=%E0%A4%A',
					},
				},
				'refresh',
			),
		).toBeUndefined()
	})

	it('answers undefined for an absent or empty cookie', () => {
		expect(readCookie({}, 'refresh')).toBeUndefined()
		expect(
			readCookie(
				{
					headers: {
						cookie: 'refresh=; session=s',
					},
				},
				'refresh',
			),
		).toBeUndefined()
	})
})

describe('sessionCookieNames', () => {
	it('keeps the shared pair unless the cookies are per client', () => {
		expect(sessionCookieNames({}, 'console')).toEqual({
			access: 'session',
			refresh: 'refresh',
		})
	})

	it("suffixes the configured names with the client's id", () => {
		expect(
			sessionCookieNames(
				{
					accessName: 'sid',
					perClient: true,
				},
				'member_app',
			),
		).toEqual({
			access: 'sid_member_app',
			refresh: 'refresh_member_app',
		})
	})

	it('refuses, per client, no client or one no cookie name can hold — never the shared pair', () => {
		expect(() =>
			sessionCookieNames(
				{
					perClient: true,
				},
				undefined,
			),
		).toThrow('cookies per client need a client id')
		expect(() =>
			sessionCookieNames(
				{
					perClient: true,
				},
				'a;b',
			),
		).toThrow('cookies per client need a client id')
	})

	it('names the shared pair a browser kept from before, per client or not', () => {
		expect(
			legacyCookieNames({
				perClient: true,
			}),
		).toEqual({
			access: 'session',
			refresh: 'refresh',
		})
	})
})
