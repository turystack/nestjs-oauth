<div align="center">
  <a href="https://tury.dev"><img src="https://tury.dev/logo.svg" alt="Turystack" width="88" height="88" /></a>
  <h1>@turystack/nestjs-oauth</h1>
  <p>An OAuth 2.0 authorization server for NestJS: Authorization Code with PKCE, and the session in httpOnly cookies.</p>
  <p>
    <a href="https://www.npmjs.com/package/@turystack/nestjs-oauth"><img src="https://img.shields.io/npm/v/@turystack/nestjs-oauth" alt="npm version" /></a>
    <a href="https://github.com/turystack/nestjs-oauth/actions/workflows/typecheck.yml"><img src="https://github.com/turystack/nestjs-oauth/actions/workflows/typecheck.yml/badge.svg?branch=main" alt="Typecheck and Lint" /></a>
    <a href="https://github.com/turystack/nestjs-oauth/actions/workflows/tests.yml"><img src="https://github.com/turystack/nestjs-oauth/actions/workflows/tests.yml/badge.svg?branch=main" alt="Tests" /></a>
    <a href="https://github.com/turystack/nestjs-oauth/actions/workflows/build.yml"><img src="https://github.com/turystack/nestjs-oauth/actions/workflows/build.yml/badge.svg?branch=main" alt="Build" /></a>
    <a href="https://github.com/turystack/nestjs-oauth/actions/workflows/tests.yml"><img src="https://img.shields.io/badge/coverage-%E2%89%A585%25%20per%20file-brightgreen" alt="Coverage of at least 85% in every file" /></a>
    <a href="https://www.typescriptlang.org"><img src="https://img.shields.io/badge/TypeScript-3178C6?logo=typescript&amp;logoColor=white" alt="TypeScript" /></a>
    <a href="https://github.com/turystack/nestjs-oauth/blob/main/LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="MIT license" /></a>
  </p>
  <p>
    <a href="https://tury.dev/libs/nestjs-oauth">Documentation</a> ·
    <a href="https://www.npmjs.com/package/@turystack/nestjs-oauth">npm</a> ·
    <a href="https://github.com/turystack/nestjs-oauth/issues">Issues</a>
  </p>
</div>

## What it solves

Authorization Code + PKCE authorization server for NestJS. Issues the session as
httpOnly cookies, so no token ever reaches the page. An installed app signs in on
its own screens and is answered with the tokens (`src/OAUTH.md`, *Native apps*).

- **No token in the page:** a web session lives in cookies that scripts cannot read.
- **Native apps too:** an installed app signs in on its own screens and receives the tokens.
- **Your sign-in, your users:** the library runs the protocol and leaves the screens to you.
- **Several API processes:** the PostgreSQL or the Redis store shares the codes between them.

## Installation

```bash
pnpm add @turystack/nestjs-oauth
```

### Peer dependencies

The host application provides these:

```bash
pnpm add @nestjs/common @nestjs/core @turystack/exceptions @turystack/nestjs-config @turystack/nestjs-access @turystack/nestjs-server reflect-metadata zod
```

The PostgreSQL store also needs `@turystack/nestjs-database` and `drizzle-orm`;
the Redis store, `@turystack/nestjs-cache` and `ioredis`. The root entry loads
neither pair.

## Example

```ts
import { Module } from '@nestjs/common'
import { AccessModule } from '@turystack/nestjs-access'
import { OAuthModule } from '@turystack/nestjs-oauth'

import { ProfileResolver } from './profile.resolver.js' // your AccessProfileResolver

@Module({
  imports: [
    AccessModule.register({
      permissions: { order: ['read'] },
      profileResolver: ProfileResolver,
      secret: process.env.ACCESS_SECRET!,
      tokenSource: 'both', // the cookie, or Authorization: Bearer
    }),
    OAuthModule.register({
      clients: [
        { id: 'console', redirectUris: ['https://console.acme.com/callback'] },
      ],
      signInUrl: 'https://auth.acme.com',
    }),
  ],
})
export class AppModule {}
```

## The sign-in answer: `next_action`

A completed sign-in step answers `{ next_action }` — `nextActionResponseSchema`
of `@turystack/nestjs-oauth/contract`, the `NextActionSchema` of
`@turystack/fields` — instead of a loose `redirect_to`: a `redirect` for a
sign-in started at `authorize`; a `session` or `choose_organization` for one an
app started. `completeAuthorization` and `identify` return it. The callback origins
are runtime configuration: `OAuthModule` registers the origin of `signInUrl`
and of every client's `redirectUris` (`https://…` or a native app's
`br.com.acme.member:`) at boot with `allowRedirectOrigins`, and the schema reads
`redirectOrigins()` on every parse — a path only while none is registered.
Version 2 removed `redirectResponseSchema`; see `src/OAUTH.md`, *The next
step*.

## Native apps and social sign-in

- **An app's sign-in never ends in a page.** A request with an `Origin` that
  names an app's `transaction_id` is refused, on every route.
  `allowNativeTransactionInBrowser: true` turns the guard off.
- **A social token belongs to one sign-in.** The page asks the provider for
  `transactionNonceOf(transactionId)` (`/contract`); the API checks it with
  `providerNonceOf(transaction)`.
- **The app's routes in your contract.** Spread `oauthNativeRoutes`
  (`@turystack/nestjs-oauth/routes`) into it.

## More than one API process

The default store keeps transactions and codes in memory: one process only.
Behind more than one task, pass a shared store, so `/authorize` on one task and
`/token` on another read the same records:

- `PostgresqlOAuthCodeStore` from `@turystack/nestjs-oauth/postgresql`. Spread
  `oauthStoreTables(schema)` into the project's schema; the migrations create
  `oauth_store_record`.
- `RedisOAuthCodeStore` from `@turystack/nestjs-oauth/redis`, with
  `CacheModule` registered with `adapter: 'redis'` (not its default).

See `src/OAUTH.md`, *The store*.

## Documentation

Options, API reference and examples:

**https://tury.dev/libs/nestjs-oauth**

## Development

```bash
pnpm install
pnpm typecheck
pnpm check
pnpm test
pnpm test:e2e   # a real Redis and Postgres, see vitest.e2e.config.ts
pnpm build
```

## License

[MIT](https://github.com/turystack/nestjs-oauth/blob/main/LICENSE) © Turystack
