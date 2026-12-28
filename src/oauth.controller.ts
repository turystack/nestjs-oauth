import { Body, Inject, Query, Req, Res } from '@nestjs/common'
import { Controller, Route } from '@turystack/nestjs-server'
import type { z } from 'zod'

import {
	type CookieReadable,
	readCookie,
	sessionCookieNames,
	writeSessionCookies,
} from '@/cookies.js'
import {
	DEFAULT_REFRESH_TIME_TO_LIVE_SECONDS,
	OAUTH_OPTIONS,
} from '@/oauth.constants.js'
import { OAuthService } from '@/oauth.service.js'
import type {
	OAuthOptions,
	OAuthRequestOrigin,
	OAuthSession,
} from '@/oauth.types.js'

import {
	authorizationQuerySchema,
	refreshQuerySchema,
	sessionRefreshRequestSchema,
	sessionResponseSchema,
	sessionTokensResponseSchema,
	tokenRequestSchema,
	transactionRequestSchema,
	transactionResponseSchema,
} from '@/contract/oauth.contract.js'
import {
	OAuthInvalidGrantException,
	OAuthInvalidRequestException,
} from '@/exceptions/oauth.exceptions.js'

/** The part of a request the session ledger records about where a sign-in came from. */
type OriginReadable = {
	headers?: Record<string, string | string[] | undefined>
	ip?: string
}

function originOf(request: OriginReadable): OAuthRequestOrigin {
	const agent = request.headers?.['user-agent']
	const agentIsArray = Array.isArray(agent)

	return {
		ip_address: request.ip ?? null,
		user_agent: (agentIsArray ? agent[0] : agent) ?? null,
	}
}

type ResponseLike = {
	getHeader?: (name: string) => number | string | string[] | undefined
	redirect: (url: string) => void
	setHeader: (name: string, value: string | string[]) => unknown
	status: (code: number) => ResponseLike
	send: (body?: unknown) => unknown
}

/** RFC 6749 5.1: an answer that carries a token, in its body or its cookies, is stored by nobody. */
function forbidStorage(response: ResponseLike): void {
	response.setHeader('Cache-Control', 'no-store')
}

/**
 * The authorization server's HTTP surface: the two ways a sign-in starts (a
 * browser's authorization, an app's transaction), the code exchange, and the
 * refresh of each.
 *
 * It carries the mechanics and none of the identity: signing in with a password
 * or with a social provider belongs to the product, which authenticates however
 * it likes and then calls `OAuthService.completeAuthorization`.
 *
 * The `auth` prefix is the audience — the OpenAPI document the routes land in;
 * the tag is the resource, so the routes group as `OAuth` there.
 *
 * Signing out is not here. The auth audience only signs people in; ending a
 * session belongs to each signed-in audience, whose own controller calls
 * `OAuthSessionService.signOut`.
 */
@Controller({
	prefix: 'auth',
	tag: 'OAuth',
})
export class OAuthController {
	constructor(
		@Inject(OAUTH_OPTIONS)
		private readonly options: OAuthOptions,
		@Inject(OAuthService)
		private readonly oauthService: OAuthService,
	) {}

	@Route({
		description:
			'Validates the client, the redirect target and the PKCE challenge, then sends the browser to the sign-in application.',
		method: 'GET',
		parameters: {
			query: authorizationQuerySchema,
		},
		path: 'authorize',
		summary: 'Start an authorization',
	})
	async authorize(
		@Query() query: z.infer<typeof authorizationQuerySchema>,
		@Res() response: ResponseLike,
	): Promise<void> {
		// The query already carries the model's names, so it is handed over as it
		// arrived — no layer in between re-cases `client_id` into something else.
		response.redirect(await this.oauthService.authorize(query))
	}

	@Route({
		description:
			'Starts a sign-in an app completes on its own screens, answered with the tokens instead of a redirect. Native clients only.',
		method: 'POST',
		parameters: {
			body: transactionRequestSchema,
		},
		path: 'transactions',
		responses: {
			201: transactionResponseSchema,
		},
		summary: 'Start a native sign-in',
	})
	async createTransaction(
		@Body() body: z.infer<typeof transactionRequestSchema>,
	): Promise<z.infer<typeof transactionResponseSchema>> {
		return this.oauthService.startTransaction(body.client_id)
	}

	@Route({
		description:
			'Exchanges a single-use authorization code for a session, delivered as httpOnly cookies.',
		method: 'POST',
		parameters: {
			body: tokenRequestSchema,
		},
		path: 'token',
		responses: {
			200: sessionResponseSchema,
		},
		summary: 'Exchange an authorization code',
	})
	async token(
		@Body() body: z.infer<typeof tokenRequestSchema>,
		@Req() request: OriginReadable & CookieReadable,
		@Res({
			passthrough: true,
		})
		response: ResponseLike,
	): Promise<z.infer<typeof sessionResponseSchema>> {
		const session = await this.oauthService.exchangeCode(
			body,
			originOf(request),
		)
		const answer = this.deliver(response, session, body.client_id)

		await this.oauthService.retireLegacy(request, response)

		return answer
	}

	@Route({
		description:
			'Rotates the refresh cookie into a new session. The browser sends the cookie on its own.',
		method: 'POST',
		parameters: {
			query: refreshQuerySchema,
		},
		path: 'refresh',
		responses: {
			200: sessionResponseSchema,
		},
		summary: 'Refresh the session',
	})
	async refresh(
		@Query() query: z.infer<typeof refreshQuerySchema>,
		@Req() request: CookieReadable,
		@Res({
			passthrough: true,
		})
		response: ResponseLike,
	): Promise<z.infer<typeof sessionResponseSchema>> {
		const parsed = refreshQuerySchema.safeParse(query ?? {})

		if (!parsed.success) {
			throw new OAuthInvalidRequestException(
				'client_id names a client: lowercase letters, digits, _ or -.',
			)
		}

		const cookie = this.options.cookie ?? {}
		const perClient = cookie.perClient === true
		const client = parsed.data.client_id
		const registered =
			client === undefined ||
			this.options.clients.some((candidate) => candidate.id === client)

		if (!registered) {
			throw new OAuthInvalidGrantException('No such client.')
		}

		if (perClient && client === undefined) {
			throw new OAuthInvalidGrantException(
				'Name the client whose session to renew: client_id.',
			)
		}

		const refreshToken = readCookie(
			request,
			sessionCookieNames(cookie, perClient ? client : undefined).refresh,
		)

		if (!refreshToken) {
			throw new OAuthInvalidGrantException('No session to refresh.')
		}

		return this.deliver(
			response,
			await this.oauthService.refresh(
				refreshToken,
				perClient ? client : undefined,
			),
			perClient ? client : undefined,
		)
	}

	@Route({
		description:
			'Rotates the refresh token an app holds into a new session, answered in the body. Reads and writes no cookie. Native clients only.',
		method: 'POST',
		parameters: {
			body: sessionRefreshRequestSchema,
		},
		path: 'session::refresh',
		responses: {
			200: sessionTokensResponseSchema,
		},
		summary: 'Refresh a native session',
	})
	async refreshSession(
		@Body() body: z.infer<typeof sessionRefreshRequestSchema>,
		@Res({
			passthrough: true,
		})
		response: ResponseLike,
	): Promise<z.infer<typeof sessionTokensResponseSchema>> {
		forbidStorage(response)

		return this.oauthService.refreshSession(body.client_id, body.refresh_token)
	}

	private deliver(
		response: ResponseLike,
		session: OAuthSession,
		client?: string,
	): z.infer<typeof sessionResponseSchema> {
		forbidStorage(response)
		writeSessionCookies(
			response,
			session,
			{
				...(this.options.cookie ?? {}),
				refreshMaxAge:
					this.options.refreshTimeToLiveSeconds ??
					DEFAULT_REFRESH_TIME_TO_LIVE_SECONDS,
			},
			client,
		)

		return {
			expires_at: session.expires_at,
		}
	}
}
