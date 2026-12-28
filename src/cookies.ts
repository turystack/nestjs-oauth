import {
	DEFAULT_ACCESS_COOKIE,
	DEFAULT_REFRESH_COOKIE,
} from '@/oauth.constants.js'
import type { OAuthCookieOptions, OAuthSession } from '@/oauth.types.js'

export type CookieWritable = {
	getHeader?: (name: string) => number | string | string[] | undefined
	setHeader: (name: string, value: string | string[]) => unknown
}

/** A request as Express hands it, with or without `cookie-parser` in front. */
export type CookieReadable = {
	cookies?: Record<string, string | undefined>
	headers?: Record<string, string | string[] | undefined>
}

/**
 * Reads one cookie: from `cookie-parser`'s `request.cookies` when it ran, from
 * the raw `Cookie` header otherwise — the API does not have to install it.
 */
export function readCookie(
	request: CookieReadable,
	name: string,
): string | undefined {
	const parsed = request.cookies?.[name]

	if (parsed) {
		return parsed
	}

	const header = request.headers?.cookie

	if (typeof header !== 'string') {
		return undefined
	}

	for (const part of header.split(';')) {
		const separator = part.indexOf('=')

		if (separator === -1) {
			continue
		}

		const cookieName = part.slice(0, separator).trim()

		if (cookieName !== name) {
			continue
		}

		const value = part.slice(separator + 1).trim()

		if (value.length === 0) {
			return undefined
		}

		// A malformed escape is a cookie nobody issued: no session, not a 500.
		try {
			return decodeURIComponent(value)
		} catch {
			return undefined
		}
	}

	return undefined
}

/** A client id a cookie name can hold: `session_<client>`. */
export const COOKIE_CLIENT_ID = /^[a-z0-9_-]+$/u

/**
 * The names of a session's two cookies: the configured ones, suffixed with
 * the client when the cookies are per client (`session_console`). Per client,
 * a client is required and must fit a cookie name: there is no falling back to
 * the shared pair, which would write one cookie and read another.
 */
export function sessionCookieNames(
	options: OAuthCookieOptions,
	client?: string,
): {
	access: string
	refresh: string
} {
	const access = options.accessName ?? DEFAULT_ACCESS_COOKIE
	const refresh = options.refreshName ?? DEFAULT_REFRESH_COOKIE

	if (options.perClient !== true) {
		return {
			access,
			refresh,
		}
	}

	const fits = client !== undefined && COOKIE_CLIENT_ID.test(client)

	if (!fits) {
		throw new Error(
			`[OAuthModule] cookies per client need a client id of lowercase letters, digits, '_' or '-', and got ${JSON.stringify(client)}`,
		)
	}

	return {
		access: `${access}_${client}`,
		refresh: `${refresh}_${client}`,
	}
}

/** The shared pair, as it was before cookies were per client. */
export function legacyCookieNames(options: OAuthCookieOptions): {
	access: string
	refresh: string
} {
	return sessionCookieNames({
		...options,
		perClient: false,
	})
}

type SerializeOptions = OAuthCookieOptions & {
	/** Seconds. `0` expires the cookie immediately. */
	maxAge: number
}

export function serializeCookie(
	name: string,
	value: string,
	options: SerializeOptions,
): string {
	const parts = [
		`${name}=${encodeURIComponent(value)}`,
		`Path=${options.path ?? '/'}`,
		`Max-Age=${Math.max(0, Math.floor(options.maxAge))}`,
		`SameSite=${(options.sameSite ?? 'lax').replace(/^./u, (first) => first.toUpperCase())}`,
		// HttpOnly is not configurable on purpose: a session a script can read is
		// a session a script can steal, and that is the whole reason the token is
		// delivered as a cookie instead of as JSON.
		'HttpOnly',
	]

	if (options.domain) {
		parts.push(`Domain=${options.domain}`)
	}

	if (options.secure !== false) {
		parts.push('Secure')
	}

	return parts.join('; ')
}

function append(response: CookieWritable, cookies: string[]): void {
	const existing = response.getHeader?.('Set-Cookie')
	const existingIsArray = Array.isArray(existing)
	const previous = existingIsArray
		? existing
		: typeof existing === 'string'
			? [
					existing,
				]
			: []

	response.setHeader('Set-Cookie', [
		...previous,
		...cookies,
	])
}

/**
 * Writes the session as two httpOnly cookies.
 *
 * The refresh cookie outlives the access cookie on purpose: when the access
 * token expires the browser still sends the refresh one, which is what lets the
 * session continue without the user seeing anything.
 */
export function writeSessionCookies(
	response: CookieWritable,
	session: OAuthSession,
	options: OAuthCookieOptions & {
		refreshMaxAge: number
	},
	client?: string,
): void {
	const names = sessionCookieNames(options, client)
	const accessMaxAge = Math.max(
		0,
		Math.floor((session.expires_at - Date.now()) / 1000),
	)

	append(response, [
		serializeCookie(names.access, session.access_token, {
			...options,
			maxAge: accessMaxAge,
		}),
		// A replay a session ledger answered inside its grace window carries no
		// refresh token: the browser keeps the one it already holds.
		...(session.refresh_token === undefined
			? []
			: [
					serializeCookie(names.refresh, session.refresh_token, {
						...options,
						maxAge: options.refreshMaxAge,
					}),
				]),
	])
}

/**
 * Expires both cookies. Sign-out has to reach the browser, not only the store —
 * `OAuthSessionService.signOut` does both.
 */
export function clearSessionCookies(
	response: CookieWritable,
	options: OAuthCookieOptions,
	client?: string,
): void {
	const names =
		client === undefined && options.perClient === true
			? legacyCookieNames(options)
			: sessionCookieNames(options, client)

	append(response, [
		serializeCookie(names.access, '', {
			...options,
			maxAge: 0,
		}),
		serializeCookie(names.refresh, '', {
			...options,
			maxAge: 0,
		}),
	])
}
