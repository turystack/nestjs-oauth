import { Global, Injectable, Module, type OnModuleInit } from '@nestjs/common'
import { ApplicationConfig } from '@nestjs/core'
import { Test } from '@nestjs/testing'
import {
	AccessModule,
	type AccessProfile,
	type AccessProfileResolver,
} from '@turystack/nestjs-access'
import { ConfigService } from '@turystack/nestjs-config'
import { beforeEach, describe, expect, it } from 'vitest'

import { OAUTH_CODE_STORE, OAUTH_OPTIONS } from '@/oauth.constants.js'
import { OAuthController } from '@/oauth.controller.js'
import { OAuthModule } from '@/oauth.module.js'
import { OAuthNativeTransactionGuard } from '@/oauth.native-transaction.guard.js'
import { OAuthService, OAuthSessionService } from '@/oauth.service.js'
import type { OAuthCodeStore } from '@/oauth.types.js'

import {
	nextActionResponseSchema,
	redirectOrigins,
	resetRedirectOrigins,
} from '@/contract/index.js'
import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

@Injectable()
class StubProfileResolver implements AccessProfileResolver {
	resolveProfile(): Promise<AccessProfile | null> {
		return Promise.resolve(null)
	}
}

@Injectable()
class RecordingStore extends MemoryOAuthCodeStore {}

@Injectable()
class StoreClient {
	readonly name = 'shared-redis'
}

@Global()
@Module({
	exports: [
		ConfigService,
		StoreClient,
	],
	providers: [
		{
			provide: ConfigService,
			useValue: {
				get: (key: string) =>
					key === 'AUTH_APP_URL' ? OPTIONS.signInUrl : undefined,
			},
		},
		StoreClient,
	],
})
class StubConfigModule {}

/** A shared store: its client injected, its connection opened on init. */
@Injectable()
class SharedStore extends MemoryOAuthCodeStore implements OnModuleInit {
	opened = false

	constructor(readonly storeClient: StoreClient) {
		super()
	}

	onModuleInit(): void {
		this.opened = true
	}
}

const OPTIONS = {
	clients: [
		{
			id: 'web',
			redirectUris: [
				'https://app.example.com/callback',
			],
		},
	],
	signInUrl: 'https://auth.example.com/',
}

async function createModule(store?: typeof RecordingStore) {
	return Test.createTestingModule({
		imports: [
			AccessModule.register({
				permissions: {},
				profileResolver: StubProfileResolver,
				secret: 'a-secret-long-enough-for-hs256-signing',
			}),
			OAuthModule.register(
				store
					? {
							...OPTIONS,
							store,
						}
					: OPTIONS,
			),
		],
	}).compile()
}

async function createFactoryModule(store?: typeof SharedStore) {
	const moduleRef = await Test.createTestingModule({
		imports: [
			StubConfigModule,
			AccessModule.register({
				permissions: {},
				profileResolver: StubProfileResolver,
				secret: 'a-secret-long-enough-for-hs256-signing',
			}),
			OAuthModule.register((config) => ({
				clients: OPTIONS.clients,
				signInUrl: config.get('AUTH_APP_URL' as never) as string,
				...(store && {
					store,
				}),
			})),
		],
	}).compile()

	await moduleRef.init()

	return moduleRef
}

/**
 * These tests boot the module rather than construct the classes.
 *
 * Constructing by hand proves the logic and hides the wiring: a constructor
 * parameter whose type was imported with `import type` still compiles, still
 * passes every unit test, and resolves to `Object` once Nest reads the emitted
 * metadata — so the failure arrives at boot, in the application, not here.
 */
describe('OAuthModule', () => {
	it('resolves the service with its dependencies injected', async () => {
		const moduleRef = await createModule()

		expect(moduleRef.get(OAuthService)).toBeInstanceOf(OAuthService)
	})

	it('resolves the controller, which is what serves the routes', async () => {
		const moduleRef = await createModule()

		expect(moduleRef.get(OAuthController)).toBeInstanceOf(OAuthController)
	})

	it('resolves the sign-out a signed-in audience injects', async () => {
		const moduleRef = await createModule()

		expect(moduleRef.get(OAuthSessionService)).toBeInstanceOf(
			OAuthSessionService,
		)
	})

	/**
	 * The auth audience only signs people in. Ending a session belongs to each
	 * signed-in audience, so the lib serves no sign-out route of its own.
	 */
	it('serves no sign-out route', () => {
		const paths = Object.getOwnPropertyNames(OAuthController.prototype).map(
			(name) =>
				Reflect.getMetadata(
					'path',
					(OAuthController.prototype as unknown as Record<string, object>)[
						name
					],
				) as string | undefined,
		)

		expect(paths).toEqual(
			expect.arrayContaining([
				'authorize',
				'token',
				'refresh',
				'transactions',
				'session\\:refresh',
			]),
		)
		expect(paths.filter((path) => path?.includes('sign-out'))).toEqual([])
	})

	/**
	 * The prefix is the audience — the OpenAPI document. The tag is the
	 * resource the routes act on, never the audience's name again.
	 */
	it('tags the routes by resource under the auth prefix', () => {
		// The key `ApiTags` of @nestjs/swagger writes, read without the package.
		const tags = (target: object) =>
			Reflect.getMetadata('swagger/apiUseTags', target) as string[]

		expect(tags(OAuthController)).toEqual([
			'OAuth',
		])
	})

	it('exposes the options without the wiring-only keys', async () => {
		const moduleRef = await createModule()
		const options = moduleRef.get(OAUTH_OPTIONS)

		expect(options).toMatchObject(OPTIONS)
		expect(options).not.toHaveProperty('store')
		expect(options).not.toHaveProperty('imports')
	})

	it('defaults to the in-memory store', async () => {
		const moduleRef = await createModule()

		expect(moduleRef.get<OAuthCodeStore>(OAUTH_CODE_STORE)).toBeInstanceOf(
			MemoryOAuthCodeStore,
		)
	})

	it('uses the store the application provided', async () => {
		const moduleRef = await createModule(RecordingStore)

		expect(moduleRef.get<OAuthCodeStore>(OAUTH_CODE_STORE)).toBeInstanceOf(
			RecordingStore,
		)
	})

	it('runs an authorization end to end through the injected service', async () => {
		const moduleRef = await createModule()
		const service = moduleRef.get(OAuthService)
		const target = await service.authorize({
			client_id: 'web',
			code_challenge: 'a'.repeat(43),
			code_challenge_method: 'S256',
			redirect_uri: 'https://app.example.com/callback',
		})

		expect(new URL(target).searchParams.get('transaction_id')).toBeTruthy()
	})

	it('uses the store the factory form returned, built with its dependencies', async () => {
		const moduleRef = await createFactoryModule(SharedStore)
		const store = moduleRef.get<OAuthCodeStore>(OAUTH_CODE_STORE)

		expect(store).toBeInstanceOf(SharedStore)
		expect((store as SharedStore).storeClient).toBeInstanceOf(StoreClient)
		expect((store as SharedStore).opened).toBe(true)
		expect(moduleRef.get(OAUTH_OPTIONS)).not.toHaveProperty('store')
		await moduleRef.close()
	})

	it('defaults the factory form to the in-memory store', async () => {
		const moduleRef = await createFactoryModule()

		expect(moduleRef.get<OAuthCodeStore>(OAUTH_CODE_STORE)).toBeInstanceOf(
			MemoryOAuthCodeStore,
		)
		expect(moduleRef.get(OAUTH_OPTIONS)).toMatchObject({
			signInUrl: OPTIONS.signInUrl,
		})
		await moduleRef.close()
	})
})

function compile(oauth: ReturnType<typeof OAuthModule.register>) {
	return Test.createTestingModule({
		imports: [
			AccessModule.register({
				permissions: {},
				profileResolver: StubProfileResolver,
				secret: 'a-secret-long-enough-for-hs256-signing',
			}),
			oauth,
		],
	}).compile()
}

describe('OAuthModule, cookies per client', () => {
	it.each([
		'web app',
		'Console',
	])(
		'refuses to boot on the client id %j, which no cookie name holds, instead of falling back to the shared pair',
		async (id) => {
			await expect(
				compile(
					OAuthModule.register({
						...OPTIONS,
						clients: [
							{
								id,
								redirectUris: [
									'https://app.example.com/callback',
								],
							},
						],
						cookie: {
							perClient: true,
						},
					}),
				),
			).rejects.toThrow('cannot be one')
		},
	)

	it('boots on client ids a cookie name holds', async () => {
		const moduleRef = await compile(
			OAuthModule.register({
				...OPTIONS,
				cookie: {
					perClient: true,
				},
			}),
		)

		expect(moduleRef.get(OAUTH_OPTIONS).cookie).toEqual({
			perClient: true,
		})
	})
})

describe('OAuthModule, the origins a sign-in may end on', () => {
	const NATIVE = {
		id: 'member',
		redirectUris: [
			'br.com.acme.member:/callback',
			'http://localhost:5173/callback',
		],
	}

	beforeEach(() => {
		resetRedirectOrigins()
	})

	it('registers the sign-in application and every callback, object form', async () => {
		await compile(
			OAuthModule.register({
				...OPTIONS,
				clients: [
					...OPTIONS.clients,
					NATIVE,
				],
			}),
		)

		expect(redirectOrigins()).toEqual([
			'https://auth.example.com',
			'https://app.example.com',
			'br.com.acme.member:',
			'http://localhost:5173',
		])
		expect(
			nextActionResponseSchema.safeParse({
				next_action: {
					type: 'redirect',
					url: 'br.com.acme.member:/callback?code=abc',
				},
			}).success,
		).toBe(true)
		expect(
			nextActionResponseSchema.safeParse({
				next_action: {
					type: 'redirect',
					url: 'https://evil.example.com/callback?code=abc',
				},
			}).success,
		).toBe(false)
	})

	it('boots on a native client with no callback, which adds no origin', async () => {
		const moduleRef = await compile(
			OAuthModule.register({
				...OPTIONS,
				clients: [
					{
						id: 'member',
						platform: 'native',
					},
				],
			}),
		)

		expect(redirectOrigins()).toEqual([
			'https://auth.example.com',
		])
		await expect(
			moduleRef.get(OAuthService).startTransaction('member'),
		).resolves.toMatchObject({
			transaction_id: expect.any(String),
		})
	})

	it('registers them from the factory form, once each across boots', async () => {
		const first = await createFactoryModule()
		const second = await createFactoryModule()

		expect(redirectOrigins()).toEqual([
			'https://auth.example.com',
			'https://app.example.com',
		])
		await first.close()
		await second.close()
	})

	it('refuses to boot on a callback that is no absolute URL, or a scheme not in reverse-domain form', async () => {
		await expect(
			compile(
				OAuthModule.register({
					...OPTIONS,
					clients: [
						{
							id: 'web',
							redirectUris: [
								'/callback',
							],
						},
					],
				}),
			),
		).rejects.toThrow(
			`[OAuthModule] the redirect URI of client 'web' "/callback" is not an absolute URL`,
		)
		await expect(
			compile(
				OAuthModule.register({
					...OPTIONS,
					clients: [
						{
							id: 'member',
							redirectUris: [
								'myapp:/callback',
							],
						},
					],
				}),
			),
		).rejects.toThrow("[allowRedirectOrigins] 'myapp:'")
		expect(redirectOrigins()).toEqual([])
	})
})

describe('the guard of the sign-in an app started', () => {
	it('stands in front of every route of the application', async () => {
		const moduleRef = await createModule()

		expect(moduleRef.get(ApplicationConfig).getGlobalGuards()).toContainEqual(
			expect.any(OAuthNativeTransactionGuard),
		)
	})
})
