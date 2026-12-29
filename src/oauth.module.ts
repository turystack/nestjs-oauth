import { type DynamicModule, Module, type Provider } from '@nestjs/common'
import { APP_GUARD, ModuleRef } from '@nestjs/core'
import { ConfigService } from '@turystack/nestjs-config'

import { COOKIE_CLIENT_ID } from '@/cookies.js'
import {
	OAUTH_CODE_STORE,
	OAUTH_OPTIONS,
	OAUTH_SESSION_LEDGER,
} from '@/oauth.constants.js'
import { OAuthController } from '@/oauth.controller.js'
import { OAuthNativeTransactionGuard } from '@/oauth.native-transaction.guard.js'
import { OAuthService, OAuthSessionService } from '@/oauth.service.js'
import type {
	OAuthCodeStore,
	OAuthModuleFactoryOptions,
	OAuthModuleOptions,
	OAuthOptions,
	OAuthSessionLedger,
} from '@/oauth.types.js'

import { allowRedirectOrigins } from '@/contract/redirect-origins.js'
import { MemoryOAuthCodeStore } from '@/store/memory-code-store.js'

const OAUTH_RESOLVED_OPTIONS = Symbol('OAUTH_RESOLVED_OPTIONS')

/**
 * What `nextActionResponseSchema` must let a sign-in end on: the origin of
 * the sign-in application (a step left, `<signInUrl>/<step>`) and, for every
 * client's callback, its `http(s)` origin — or, for a native app's
 * private-use scheme (`br.com.acme.member:/callback`, whose URL has no
 * origin), the scheme itself.
 */
function redirectOriginsOf(options: OAuthOptions): string[] {
	const originOf = (uri: string, owner: string): string => {
		let url: URL

		try {
			url = new URL(uri)
		} catch {
			throw new Error(
				`[OAuthModule] ${owner} ${JSON.stringify(uri)} is not an absolute URL`,
			)
		}

		return url.origin === 'null' ? url.protocol : url.origin
	}

	return [
		originOf(options.signInUrl, 'signInUrl'),
		...options.clients.flatMap((client) =>
			(client.redirectUris ?? []).map((uri) =>
				originOf(uri, `the redirect URI of client '${client.id}'`),
			),
		),
	]
}

@Module({})
export class OAuthModule {
	/**
	 * Registers the authorization server globally — once, in the API root.
	 *
	 * It needs `AccessModule` registered: this module decides *whether* a session
	 * may be issued, and `AccessTokenService` is what mints it.
	 *
	 * The `(config) => options` factory form injects the `ConfigService` from
	 * `@turystack/nestjs-config` at boot.
	 */
	static register(
		options:
			| OAuthModuleOptions
			| ((config: ConfigService) => OAuthModuleFactoryOptions),
	): DynamicModule {
		return {
			controllers: [
				OAuthController,
			],
			exports: [
				OAUTH_OPTIONS,
				OAUTH_CODE_STORE,
				OAUTH_SESSION_LEDGER,
				OAuthService,
				OAuthSessionService,
			],
			global: true,
			imports: typeof options === 'function' ? [] : (options.imports ?? []),
			module: OAuthModule,
			providers: OAuthModule._resolveProviders(options),
		}
	}

	private static _resolveOptions(
		optionsOrFactory:
			| OAuthModuleOptions
			| ((config: ConfigService) => OAuthModuleFactoryOptions),
		config?: ConfigService,
	): OAuthModuleFactoryOptions {
		if (typeof optionsOrFactory !== 'function') {
			return optionsOrFactory
		}

		if (!config) {
			throw new Error(
				'[OAuthModule] register((config) => ...) requires ConfigModule (@turystack/nestjs-config) to be registered',
			)
		}

		return optionsOrFactory(config)
	}

	private static _resolveProviders(
		optionsOrFactory:
			| OAuthModuleOptions
			| ((config: ConfigService) => OAuthModuleFactoryOptions),
	): Provider[] {
		// The factory form's options exist only once the factory runs, so its
		// `store` is chosen then and built by Nest with its dependencies; the
		// object form names it up front, as a class provider.
		const storeProvider: Provider =
			typeof optionsOrFactory === 'function'
				? {
						inject: [
							OAUTH_RESOLVED_OPTIONS,
							ModuleRef,
						],
						provide: OAUTH_CODE_STORE,
						useFactory: (
							options: OAuthModuleFactoryOptions,
							moduleRef: ModuleRef,
						): Promise<OAuthCodeStore> =>
							moduleRef.create(options.store ?? MemoryOAuthCodeStore),
					}
				: {
						provide: OAUTH_CODE_STORE,
						useClass: optionsOrFactory.store ?? MemoryOAuthCodeStore,
					}

		// No ledger is a value, not a missing provider: the service then keeps
		// the signed refresh token and the store's sign-out list.
		const ledgerProvider: Provider =
			typeof optionsOrFactory === 'function'
				? {
						inject: [
							OAUTH_RESOLVED_OPTIONS,
							ModuleRef,
						],
						provide: OAUTH_SESSION_LEDGER,
						useFactory: (
							options: OAuthModuleFactoryOptions,
							moduleRef: ModuleRef,
						): Promise<OAuthSessionLedger> | null =>
							options.sessions ? moduleRef.create(options.sessions) : null,
					}
				: optionsOrFactory.sessions
					? {
							provide: OAUTH_SESSION_LEDGER,
							useClass: optionsOrFactory.sessions,
						}
					: {
							provide: OAUTH_SESSION_LEDGER,
							useValue: null,
						}

		return [
			{
				inject: [
					{
						optional: true,
						token: ConfigService,
					},
				],
				provide: OAUTH_RESOLVED_OPTIONS,
				useFactory: (config?: ConfigService) =>
					OAuthModule._resolveOptions(optionsOrFactory, config),
			},
			{
				inject: [
					OAUTH_RESOLVED_OPTIONS,
				],
				provide: OAUTH_OPTIONS,
				useFactory: (options: OAuthModuleOptions): OAuthOptions => {
					const { imports, sessions, store, ...oauthOptions } = options

					if (oauthOptions.cookie?.perClient === true) {
						for (const client of oauthOptions.clients) {
							const fits = COOKIE_CLIENT_ID.test(client.id)

							if (!fits) {
								throw new Error(
									`[OAuthModule] cookies per client name a cookie after each client, and ${JSON.stringify(client.id)} cannot be one — lowercase letters, digits, '_' or '-'`,
								)
							}
						}
					}

					// The login's `next_action` is checked against these on every
					// parse (`nextActionResponseSchema`), so a callback this server
					// was not configured with never leaves it.
					allowRedirectOrigins(redirectOriginsOf(oauthOptions))

					return oauthOptions
				},
			},
			storeProvider,
			ledgerProvider,
			OAuthService,
			OAuthSessionService,
			{
				provide: APP_GUARD,
				useClass: OAuthNativeTransactionGuard,
			},
		]
	}
}
