import {
	NextActionSchema,
	NextActionVariantSchema,
	RedirectNextActionSchema,
} from '@turystack/fields'
import { z } from 'zod'

import { LOGIN_HINT_MAX_LENGTH } from '@/oauth.constants.js'

import { redirectOrigins } from '@/contract/redirect-origins.js'

/**
 * The wire shape of the authorization flow, for a project's contract to import
 * and extend.
 *
 * Every product signs people in through the same protocol: the sign-in
 * application receives a pending authorization as `?transaction_id=`, sends it back with
 * the credentials, and is answered with the next step — `next_action`: where
 * the browser goes next, or, for an app that started the sign-in itself, the
 * session. These schemas are that protocol, declared once here
 * instead of by hand in each project. The names on the wire (`transaction_id`,
 * `next_action`) are the protocol's and do not change; the TypeScript names
 * are spelled out.
 *
 * This module imports `zod` and `@turystack/fields` and nothing heavier, so a
 * route contract and a browser bundle can load it without NestJS.
 */

/** A transaction id as `OAuthService` issues it: 32 random bytes, base64url. */
const TRANSACTION_ID_EXAMPLE = 'o8mCAJOW_dgXQdQCsaOQuGqAbrCSiQ93yQiLpBR824k'

/** The pending authorization a sign-in step belongs to: the `transaction_id` the browser or the app carries. */
export const transactionIdSchema = z.string().min(1).meta({
	description: 'Pending authorization',
	example: TRANSACTION_ID_EXAMPLE,
})

/**
 * The `transaction_id` field alone. A sign-in body extends it (`.extend(
 * transactionSchema.shape)`) and a query that only names the authorization is
 * this schema as is.
 */
export const transactionSchema = z.object({
	transaction_id: transactionIdSchema,
})

/**
 * The tokens of a session, as an app that keeps them itself is answered:
 * never a browser's answer, whose tokens are httpOnly cookies.
 */
export const sessionTokensResponseSchema = z.object({
	access_token: z.string().min(1).meta({
		description: 'Token sent as Authorization: Bearer',
		example: 'eyJhbGciOiJIUzI1NiJ9.eyJ1c2VyX2lkIjoidXNyXzEifQ.c2ln',
	}),
	expires_at: z.number().meta({
		description: 'When the access token expires, in epoch milliseconds',
		example: 1767225600000,
	}),
	refresh_token: z.string().min(1).meta({
		description: 'Token that renews the session, replaced on each refresh',
		example: 'Qm9vC4dW1pXhT0yJ7rNsZfKeLuAgIbVo2tPqMxEwR3k',
	}),
})

const sessionNextActionSchema = NextActionVariantSchema(
	'session',
	sessionTokensResponseSchema.shape,
	{
		description: 'Signed in: the tokens, for the app to keep.',
		id: 'SessionNextAction',
	},
)

const chooseOrganizationNextActionSchema = NextActionVariantSchema(
	'choose_organization',
	{},
	{
		description: 'Ask which organization to act for, on the app itself.',
		example: {
			type: 'choose_organization',
		},
		id: 'ChooseOrganizationNextAction',
	},
)

/**
 * What a completed sign-in step answers: `next_action`, the one next step of
 * the flow, a union by `type` — exactly what `completeAuthorization` and
 * `identify` return.
 *
 * - `redirect` — the sign-in started at `authorize`: the URL of the client's
 *   callback with a code, or of the page of a step left
 *   (`<signInUrl>/<step>?transaction_id=…`).
 * - `session` — it started at `POST auth/transactions`: the tokens.
 * - `choose_organization` — it started there too, and the person has an
 *   organization to choose first.
 *
 * No other step is declared on purpose: an `external_link` accepts any
 * `https` page, which would let a sign-in answer leave the registered origins
 * by changing its `type`. A step-up `challenge` joins the union when one
 * exists.
 *
 * The union is the named model `SignInNextAction` and each step a named model
 * of its own: the generated client types the sign-in's answer by them.
 *
 * A `redirect` is a path of the sign-in application or an absolute URL on an
 * origin `redirectOrigins()` lists — read on every parse, since the callbacks
 * are runtime configuration `OAuthModule` registers at boot
 * (`allowRedirectOrigins`). With none registered it is a path only, so the
 * response transform refuses a callback the server was not configured with.
 *
 * @example
 * return { next_action: await oauth.completeAuthorization(id, userId) }
 */
export const nextActionResponseSchema = z.object({
	next_action: NextActionSchema(
		[
			RedirectNextActionSchema({
				origins: redirectOrigins,
			}),
			sessionNextActionSchema,
			chooseOrganizationNextActionSchema,
		],
		{
			id: 'SignInNextAction',
		},
	).meta({
		description: 'The next step: where to go, or the session opened',
		example: {
			type: 'redirect',
			// A path: the example holds whether or not a callback origin is registered (the Design runs no OAuthModule).
			url: '/identify?transaction_id=o8mCAJOW_dgXQdQCsaOQuGqAbrCSiQ93yQiLpBR824k',
		},
	}),
})

/** What a completed sign-in step answers, as the server returns it. */
export type NextActionResponse = z.infer<typeof nextActionResponseSchema>

/** `GET auth/authorize`: what a client sends to start an authorization. */
export const authorizationQuerySchema = z.object({
	client_id: z.string().min(1).meta({
		description: 'Registered client',
		example: 'console',
	}),
	code_challenge: z.string().min(1).meta({
		description: 'PKCE challenge, the S256 of the verifier',
		example: 'v9GOoXV2NMgefi4WEPiJmzZak_9SmSN6h8nOrh5tUYg',
	}),
	code_challenge_method: z.string().min(1).meta({
		description: 'PKCE method; only S256 is accepted',
		example: 'S256',
	}),
	// What the client says about the sign-in it starts, kept on the server for
	// the sign-in application (OpenID Connect's name). Bounded: it is stored.
	login_hint: z.string().max(LOGIN_HINT_MAX_LENGTH).optional().meta({
		description: 'Hint for the sign-in, kept with the authorization',
		example: 'sign-up',
	}),
	redirect_uri: z.string().url().meta({
		description: 'Registered callback of the client',
		example: 'https://console.example.com/callback',
	}),
	scope: z.string().optional().meta({
		description: 'Space-separated scopes',
		example: 'console',
	}),
	state: z.string().optional().meta({
		description: 'Opaque value returned to the callback',
		example: 'b1c9e4',
	}),
})

/** `POST auth/transactions`: the native client starting a sign-in. */
export const transactionRequestSchema = z.object({
	client_id: z.string().min(1).meta({
		description: 'Registered native client',
		example: 'member_app',
	}),
})

/** The sign-in started: what each step sends back, and until when. */
export const transactionResponseSchema = transactionSchema.extend({
	expires_at: z.number().meta({
		description: 'When the pending sign-in expires, in epoch milliseconds',
		example: 1767225600000,
	}),
})

/** `POST auth/token`: the single-use code and the PKCE verifier that proves it. */
export const tokenRequestSchema = z.object({
	client_id: z.string().min(1).meta({
		description: 'Client the code was issued to',
		example: 'console',
	}),
	code: z.string().min(1).meta({
		description: 'Single-use authorization code',
		example: 'G7evv2oG8OmUU-QSpSSqk_4SIsfRP3pYdnjeJes9FcU',
	}),
	code_verifier: z.string().min(1).meta({
		description: 'PKCE verifier behind the challenge',
		example: 'Qs4QEDhJ6R_WUf9-DhNKCP7cBqLA3lUyYHJJWIBNXtM',
	}),
	redirect_uri: z.string().url().meta({
		description: 'Callback the authorization used',
		example: 'https://console.example.com/callback',
	}),
})

/**
 * `POST auth/refresh`: which client's session to renew. With cookies per
 * client the browser holds one refresh cookie per app on the API's host, and
 * the app names its own.
 */
export const refreshQuerySchema = z.object({
	client_id: z
		.string()
		.regex(/^[a-z0-9_-]+$/u)
		.optional()
		.meta({
			description: 'Client whose session to renew',
			example: 'console',
		}),
})

/** `POST auth/session:refresh`: the refresh token an app holds. */
export const sessionRefreshRequestSchema = z.object({
	client_id: z.string().min(1).meta({
		description: 'Native client the session belongs to',
		example: 'member_app',
	}),
	refresh_token: z.string().min(1).meta({
		description: 'Refresh token of the last session answered',
		example: 'Qm9vC4dW1pXhT0yJ7rNsZfKeLuAgIbVo2tPqMxEwR3k',
	}),
})

/**
 * What the browser gets back instead of a token.
 *
 * The session itself is two httpOnly cookies, unreadable by the page. This is
 * the one thing the page is allowed to know: when the session stops being
 * valid, so a reload can decide which route to render without asking the API
 * first — which is what keeps a protected screen from flashing a login form.
 */
export const sessionResponseSchema = z.object({
	expires_at: z.number().meta({
		description: 'When the session ends, in epoch milliseconds',
		example: 1767225600000,
	}),
})
