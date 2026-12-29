import { readFileSync } from 'node:fs'
import path from 'node:path'

import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { z } from 'zod'

import { randomToken } from '@/pkce.js'

import * as contract from '@/contract/index.js'
import {
	allowRedirectOrigins,
	authorizationQuerySchema,
	type NextActionResponse,
	nextActionResponseSchema,
	redirectOrigins,
	resetRedirectOrigins,
	sessionRefreshRequestSchema,
	sessionResponseSchema,
	sessionTokensResponseSchema,
	tokenRequestSchema,
	transactionIdSchema,
	transactionRequestSchema,
	transactionResponseSchema,
	transactionSchema,
} from '@/contract/index.js'

const SOURCE = path.resolve(__dirname, '..')

/**
 * Every package a module reaches through its imports, following the
 * package's own files (`@/…` and relative) and collecting the rest.
 */
function packagesReachedFrom(entry: string): Set<string> {
	const reached = new Set<string>()
	const visited = new Set<string>()
	const pending = [
		entry,
	]

	while (pending.length > 0) {
		const file = pending.pop() as string

		const alreadyVisited = visited.has(file)

		if (alreadyVisited) {
			continue
		}

		visited.add(file)

		const text = readFileSync(file, 'utf8')
		const specifiers = [
			...text.matchAll(/\b(?:from|import)\s*\(?\s*['"]([^'"]+)['"]/gu),
		].map((match) => match[1] as string)

		for (const specifier of specifiers) {
			const isAliased = specifier.startsWith('@/')
			const isRelative = specifier.startsWith('.')

			if (isAliased) {
				pending.push(
					path.join(SOURCE, specifier.slice(2).replace(/\.js$/u, '.ts')),
				)
			} else if (isRelative) {
				pending.push(
					path.resolve(path.dirname(file), specifier.replace(/\.js$/u, '.ts')),
				)
			} else {
				reached.add(specifier)
			}
		}
	}

	return reached
}

function fieldsOf(schema: z.ZodObject): Array<
	[
		string,
		z.ZodType,
	]
> {
	return Object.entries(schema.shape) as Array<
		[
			string,
			z.ZodType,
		]
	>
}

const OBJECT_SCHEMAS = {
	authorizationQuerySchema,
	nextActionResponseSchema,
	sessionRefreshRequestSchema,
	sessionResponseSchema,
	sessionTokensResponseSchema,
	tokenRequestSchema,
	transactionRequestSchema,
	transactionResponseSchema,
	transactionSchema,
}

function redirectTo(url: string) {
	return nextActionResponseSchema.safeParse({
		next_action: {
			type: 'redirect',
			url,
		},
	})
}

describe('@turystack/nestjs-oauth/contract', () => {
	beforeEach(() => {
		resetRedirectOrigins()
	})

	afterEach(() => {
		resetRedirectOrigins()
	})

	it('exports exactly the protocol schemas and the redirect origins registry', () => {
		expect(Object.keys(contract).sort()).toEqual([
			'allowRedirectOrigins',
			'authorizationQuerySchema',
			'nextActionResponseSchema',
			'redirectOrigins',
			'resetRedirectOrigins',
			'sessionRefreshRequestSchema',
			'sessionResponseSchema',
			'sessionTokensResponseSchema',
			'tokenRequestSchema',
			'transactionIdSchema',
			'transactionNonceOf',
			'transactionRequestSchema',
			'transactionResponseSchema',
			'transactionSchema',
		])
	})

	it('reaches zod and @turystack/fields and no other package, NestJS least of all', () => {
		expect(
			[
				...packagesReachedFrom(path.join(SOURCE, 'contract/index.ts')),
			].sort(),
		).toEqual([
			'@turystack/fields',
			'zod',
		])
	})

	it('sees the runtime the main entry pulls, so the walk is not blind', () => {
		const reached = packagesReachedFrom(path.join(SOURCE, 'index.ts'))

		expect(reached.has('@nestjs/common')).toBe(true)
		expect(reached.has('node:crypto')).toBe(true)
	})

	it('describes every field, with an example its own schema accepts', () => {
		allowRedirectOrigins([
			'https://console.example.com',
		])

		for (const [name, schema] of Object.entries(OBJECT_SCHEMAS)) {
			for (const [field, fieldSchema] of fieldsOf(schema)) {
				const meta = fieldSchema.meta()

				expect(meta?.description, `${name}.${field}`).toEqual(
					expect.any(String),
				)
				expect(meta?.example, `${name}.${field}`).toBeDefined()
				expect(
					fieldSchema.safeParse(meta?.example).success,
					`${name}.${field}`,
				).toBe(true)
			}
		}
	})

	it('keeps the protocol names on the wire', () => {
		expect(Object.keys(transactionSchema.shape)).toEqual([
			'transaction_id',
		])
		expect(transactionSchema.shape.transaction_id).toBe(transactionIdSchema)
		expect(Object.keys(nextActionResponseSchema.shape)).toEqual([
			'next_action',
		])
	})

	it('answers a path only while no origin is registered (fail-closed)', () => {
		expect(redirectOrigins()).toEqual([])
		expect(redirectTo('/organization?transaction_id=abc').success).toBe(true)
		expect(
			redirectTo('https://console.example.com/callback?code=abc').success,
		).toBe(false)
		expect(redirectTo('br.com.acme.member:/callback?code=abc').success).toBe(
			false,
		)
	})

	it('answers an absolute URL only on an origin or scheme registered, read on every parse', () => {
		allowRedirectOrigins([
			'https://auth.example.com',
			'https://console.example.com',
		])

		expect(
			redirectTo('https://console.example.com/callback?code=abc').success,
		).toBe(true)
		expect(
			redirectTo('https://auth.example.com/organization?transaction_id=abc')
				.success,
		).toBe(true)
		expect(
			redirectTo('https://console.example.com.evil.com/callback').success,
		).toBe(false)
		expect(redirectTo('br.com.acme.member:/callback?code=abc').success).toBe(
			false,
		)

		allowRedirectOrigins([
			'br.com.acme.member:',
		])

		expect(redirectTo('br.com.acme.member:/callback?code=abc').success).toBe(
			true,
		)
		expect(
			redirectTo('br.com.acme.member.evil:/callback?code=abc').success,
		).toBe(false)
	})

	it('accumulates origins once each and refuses one that is not an origin nor a reverse-domain scheme', () => {
		allowRedirectOrigins([
			'https://console.example.com',
			'https://console.example.com',
		])
		allowRedirectOrigins([
			'https://console.example.com',
			'br.com.acme.member:',
		])

		expect(redirectOrigins()).toEqual([
			'https://console.example.com',
			'br.com.acme.member:',
		])

		for (const origin of [
			'https://console.example.com/callback',
			'myapp:',
			'javascript:',
			'console.example.com',
		]) {
			expect(
				() =>
					allowRedirectOrigins([
						'https://app.example.com',
						origin,
					]),
				origin,
			).toThrow(/^\[allowRedirectOrigins\] .* is not an http\(s\) origin/u)
		}

		expect(redirectOrigins()).toEqual([
			'https://console.example.com',
			'br.com.acme.member:',
		])
	})

	it('answers no step it does not declare: an external link or a challenge cannot leave the registered origins', () => {
		expect(
			nextActionResponseSchema.safeParse({
				next_action: {
					expires_at: null,
					type: 'external_link',
					url: 'https://evil.example.com/phish',
				},
			}).success,
		).toBe(false)
		expect(
			nextActionResponseSchema.safeParse({
				next_action: {
					expires_at: null,
					kind: 'step_up',
					type: 'challenge',
					url: null,
				},
			}).success,
		).toBe(false)
		expect(
			nextActionResponseSchema.safeParse({
				redirect_to: '/home',
			}).success,
		).toBe(false)
	})

	it('holds its own example with no callback origin registered, as the Design runs', () => {
		const example = (
			z.globalRegistry.get(nextActionResponseSchema.shape.next_action) as {
				example: unknown
			}
		).example

		expect(
			nextActionResponseSchema.safeParse({
				next_action: example,
			}).success,
		).toBe(true)
	})

	it('answers the step as the named union SignInNextAction of named models, so the generated client types each', () => {
		const document = z.toJSONSchema(nextActionResponseSchema, {
			unrepresentable: 'any',
		}) as unknown as {
			$defs?: Record<
				string,
				{
					oneOf?: {
						$ref: string
					}[]
				}
			>
			properties: {
				next_action: {
					$ref?: string
				}
			}
		}

		expect(document.properties.next_action.$ref).toBe(
			'#/$defs/SignInNextAction',
		)
		expect(document.$defs?.SignInNextAction?.oneOf).toEqual(
			[
				'RedirectNextAction',
				'SessionNextAction',
				'ChooseOrganizationNextAction',
			].map((name) => ({
				$ref: `#/$defs/${name}`,
			})),
		)
	})

	it('answers a session with both tokens, and the choice of organization with nothing else', () => {
		const session = {
			access_token: 'access',
			expires_at: 1767225600000,
			refresh_token: 'refresh',
			type: 'session',
		}
		const parsed = (next_action: unknown) =>
			nextActionResponseSchema.safeParse({
				next_action,
			})

		expect(parsed(session).data).toEqual({
			next_action: session,
		})

		for (const field of [
			'access_token',
			'expires_at',
			'refresh_token',
		]) {
			expect(
				parsed({
					...session,
					[field]: undefined,
				}).success,
				field,
			).toBe(false)
		}

		expect(
			parsed({
				transaction_id: 'abc',
				type: 'choose_organization',
			}).data,
		).toEqual({
			next_action: {
				type: 'choose_organization',
			},
		})
	})

	it('spells what starts and what renews a native sign-in', () => {
		expect(Object.keys(transactionRequestSchema.shape)).toEqual([
			'client_id',
		])
		expect(Object.keys(transactionResponseSchema.shape).sort()).toEqual([
			'expires_at',
			'transaction_id',
		])
		expect(Object.keys(sessionRefreshRequestSchema.shape).sort()).toEqual([
			'client_id',
			'refresh_token',
		])
		expect(Object.keys(sessionTokensResponseSchema.shape).sort()).toEqual([
			'access_token',
			'expires_at',
			'refresh_token',
		])
	})

	it('publishes the generic location rule, not the origins of one environment', () => {
		allowRedirectOrigins([
			'https://registered.example.com',
		])

		expect(
			JSON.stringify(
				z.toJSONSchema(nextActionResponseSchema, {
					unrepresentable: 'any',
				}),
			),
		).not.toContain('registered')
	})

	it('accepts the transaction id the service issues and refuses an empty one', () => {
		expect(transactionIdSchema.safeParse(randomToken()).success).toBe(true)
		expect(
			transactionIdSchema.safeParse(transactionIdSchema.meta()?.example)
				.success,
		).toBe(true)
		expect(transactionIdSchema.safeParse('').success).toBe(false)
		expect(transactionSchema.safeParse({}).success).toBe(false)
	})

	it("extends into a project's sign-in body and keeps the description", () => {
		const signInBody = z
			.object({
				password: z.string().min(1),
			})
			.extend(transactionSchema.shape)
			.strict()

		expect(
			signInBody.parse({
				password: 'secret',
				transaction_id: 'abc',
			}),
		).toEqual({
			password: 'secret',
			transaction_id: 'abc',
		})
		expect(
			signInBody.safeParse({
				password: 'secret',
			}).success,
		).toBe(false)
		expect(
			signInBody.safeParse({
				extra: true,
				password: 'secret',
				transaction_id: 'abc',
			}).success,
		).toBe(false)

		const document = z.toJSONSchema(signInBody) as {
			properties: Record<
				string,
				{
					description?: string
				}
			>
		}

		expect(document.properties.transaction_id?.description).toBe(
			'Pending authorization',
		)
	})

	it('validates what the authorization server reads', () => {
		expect(
			authorizationQuerySchema.safeParse({
				client_id: 'console',
				code_challenge: 'challenge',
				code_challenge_method: 'S256',
				redirect_uri: 'not a url',
			}).success,
		).toBe(false)
		expect(
			authorizationQuerySchema.safeParse({
				client_id: 'console',
				code_challenge: 'challenge',
				code_challenge_method: 'S256',
				login_hint: 'x'.repeat(2049),
				redirect_uri: 'https://console.example.com/callback',
			}).success,
		).toBe(false)
		expect(
			tokenRequestSchema.safeParse({
				client_id: 'console',
				code: '',
				code_verifier: 'verifier',
				redirect_uri: 'https://console.example.com/callback',
			}).success,
		).toBe(false)
	})
})
