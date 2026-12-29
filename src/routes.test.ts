import 'reflect-metadata'

import { describe, expect, it } from 'vitest'

import { OAuthController } from '@/oauth.controller.js'
import { oauthNativeRoutes } from '@/routes.js'

describe('oauthNativeRoutes', () => {
	it('declares the two routes an app signs in with', () => {
		expect(
			oauthNativeRoutes.map(
				({ audience, method, operationId, path, status }) => ({
					audience,
					method,
					operationId,
					path,
					status,
				}),
			),
		).toEqual([
			{
				audience: 'auth',
				method: 'POST',
				operationId: 'createTransaction',
				path: 'transactions',
				status: 201,
			},
			{
				audience: 'auth',
				method: 'POST',
				operationId: 'refreshSession',
				path: 'session:refresh',
				status: 200,
			},
		])
	})

	it.each(oauthNativeRoutes)(
		'is served by the controller at $path',
		(route) => {
			const handler = OAuthController.prototype[route.operationId as never]
			// The served path escapes the colon; the document does not.
			const served = String(Reflect.getMetadata('path', handler)).replace(
				/\\:|::/u,
				':',
			)

			expect(served.replace(/^\//u, '')).toBe(route.path)
		},
	)

	it.each(oauthNativeRoutes)('answers its own schema at $path', (route) => {
		expect(route.response?.safeParse(route.mocks?.default)?.success).toBe(true)
	})
})
