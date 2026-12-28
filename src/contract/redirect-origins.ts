import { RedirectNextActionSchema } from '@turystack/fields'

/**
 * Where the end of a sign-in may send the browser, besides a path of the
 * sign-in application: the registry `nextActionResponseSchema` reads on every
 * parse.
 *
 * The URL a login answers is absolute — the client's registered callback, on
 * another app's origin or a native app's private-use scheme
 * (`br.com.acme.member:/callback?code=…`, RFC 8252 7.1), or a step of the
 * sign-in application (`<signInUrl>/<step>?transaction_id=…`). Those origins
 * are runtime configuration, while the contract is declared once and
 * validated by the response transform and by the mocks; so the contract reads
 * them here, and `OAuthModule` fills this at boot from `signInUrl` and every
 * client's `redirectUris`.
 *
 * Empty, a redirect is a path only (fail-closed). It is plain module state —
 * no NestJS — so a route contract or a browser bundle imports it as is; a
 * process holding two copies of this package holds two registries.
 */
let allowed: readonly string[] = Object.freeze([])

/**
 * Adds origins a sign-in may end on: each an `http(s)` origin with nothing
 * after (`https://console.acme.com`) or a private-use scheme in reverse-domain
 * form ending in `:` (`br.com.acme.member:`). Accumulates: an entry already
 * allowed, or listed twice, is kept once. Nothing is added when one entry is
 * refused.
 *
 * @throws when an entry is neither an `http(s)` origin nor a private-use
 * scheme in reverse-domain form.
 *
 * @example
 * allowRedirectOrigins(['https://console.acme.com', 'br.com.acme.member:'])
 */
export function allowRedirectOrigins(origins: readonly string[]): void {
	const added = [
		...new Set(origins),
	].filter((origin) => !allowed.includes(origin))

	try {
		RedirectNextActionSchema({
			origins: added,
		})
	} catch (error) {
		const reason = (error as Error).message

		throw new Error(
			reason.replace('[RedirectNextActionSchema]', '[allowRedirectOrigins]'),
		)
	}

	if (added.length === 0) {
		return
	}

	allowed = Object.freeze([
		...allowed,
		...added,
	])
}

/**
 * The origins a sign-in may end on, as `allowRedirectOrigins` accumulated
 * them — the function `nextActionResponseSchema` passes to
 * `RedirectNextActionSchema({ origins })`, read on every parse.
 */
export function redirectOrigins(): readonly string[] {
	return allowed
}

/** Empties the registry. For tests: an application never forgets an origin it booted with. */
export function resetRedirectOrigins(): void {
	allowed = Object.freeze([])
}
