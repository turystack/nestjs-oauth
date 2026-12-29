# OAuth

Authorization Code + PKCE for NestJS. The session leaves as two httpOnly
cookies, so a script on the page has no token to steal. An installed app signs
in on its own screens instead, and is answered with the tokens: see *Native
apps*.

## What it owns, and what it does not

It owns the **mechanics**: who may start a flow, whether a redirect target is
registered, what an authorization code is worth, and how a code becomes a
session.

It deliberately does not know **who the user is**. Checking a password,
verifying a social provider's ID token and looking a person up belong to the
product's identity domain. The seam is one call:

```text
apps/<product>  →  GET  /api/v1/auth/authorize     this package validates
                                                   and redirects
apps/auth       →  authenticates however it likes  YOUR code
apps/auth       →  OAuthService.completeAuthorization(transactionId, user.user_id)
                                                   this package issues the code
apps/<product>  →  POST /api/v1/auth/token         this package sets the cookies
apps/<product>  →  POST /api/v1/<audience>/session:sign-out
                                                   YOUR controller, which calls
                                                   OAuthSessionService.signOut
```

## Setup

Register it once, in the API root, beside `AccessModule` — this module decides
*whether* a session may be issued, and `AccessTokenService` is what mints it.

```ts
import { AccessModule } from '@turystack/nestjs-access'
import { OAuthModule } from '@turystack/nestjs-oauth'

@Module({
  imports: [
    ConfigModule.register({ schema: configSchema }),
    AccessModule.register((config) => ({
      secret: config.get('ACCESS_SECRET'),
      permissions: PERMISSIONS,
      profileResolver: ProfileResolverService,
      // The web session arrives as a cookie; a server-to-server client or a CLI
      // sends Authorization: Bearer against the same API.
      tokenSource: 'both',
    })),
    OAuthModule.register((config) => ({
      clients: [
        { id: 'console', redirectUris: ['https://console.acme.com/callback'] },
        { id: 'app', redirectUris: ['https://app.acme.com/callback'] },
        { id: 'member_app', platform: 'native' },
      ],
      // Asked for by a native client on a session ledger (`sessions`).
      refreshTokenSecret: config.get('ACCESS_SECRET'),
      signInUrl: config.get('AUTH_APP_URL'),
    })),
  ],
})
export class AppModule {}
```

### OAuthModuleOptions

| Property | Type | Required | Description |
|---|---|---|---|
| `clients` | `OAuthClient[]` | Yes | Registered clients. `platform` is `web` (default) or `native`. A web client carries exact `redirectUris`; a native one may have none |
| `signInUrl` | `string` | Yes | Absolute URL of the sign-in application |
| `codeTimeToLiveSeconds` | `number` | No | Seconds an authorization code stays usable. Default `60` |
| `transactionTimeToLiveSeconds` | `number` | No | Seconds an unfinished authorization stays usable. Default `600` |
| `refreshTimeToLiveSeconds` | `number` | No | Seconds the refresh cookie lives. Default `604800` |
| `refreshTokenSecret` | `string` | With a native client and `sessions` | Derives an app's next refresh token from the one it presents. 32 characters or more, the same on every process; `AccessModule`'s `secret` serves. Missing or shorter, the boot fails |
| `cookie` | `OAuthCookieOptions` | No | Names, domain, `SameSite`, `Secure`, and `perClient` — see *Cookies per client* |
| `allowNativeTransactionInBrowser` | `boolean` | No | Lets a page go on with a sign-in an app started. Default `false` — see *Native apps* |
| `store` | `Type<OAuthCodeStore>` | No | Replaces the in-memory store. **Required for more than one API process**: `PostgresqlOAuthCodeStore` (`/postgresql`) or `RedisOAuthCodeStore` (`/redis`). Works in both forms: the factory's `store` is built once the factory runs, with its dependencies injected and its lifecycle hooks called |
| `sessions` | `Type<OAuthSessionLedger>` | No | The product's session ledger — see *Sessions kept by the product*. Built like `store`, in either form |

## Routes

All under the `auth` prefix, so they land in the `auth` audience's own OpenAPI
document. The prefix is the audience; the tag is the resource: all of them are
tagged `OAuth` (`OAuthController`).

| Route | Purpose |
|---|---|
| `GET /authorize` | Validates client, redirect target and challenge, then redirects to `signInUrl?transaction_id=…&client_id=…` (plus `login_hint` when the client sent one, ≤ 2048 characters, also kept on the transaction) |
| `POST /token` | Exchanges a single-use code for the session cookies; answers `{ expires_at }` |
| `POST /refresh?client_id=` | Rotates the refresh cookie into a new session; answers `{ expires_at }`. A signed-out token is refused with `oauth.invalid_grant`. With cookies per client, `client_id` names whose pair to renew |
| `POST /transactions` | Native clients. `{ client_id }` → 201 `{ transaction_id, expires_at }`. A web or unknown client answers `oauth.invalid_request` |
| `POST /session:refresh` | Native clients. `{ client_id, refresh_token }` → `{ access_token, refresh_token, expires_at }`. Reads and writes no cookie. Any refusal is `oauth.invalid_grant`. With a session ledger, repeating it answers the same `refresh_token` until that one is used |

Every `expires_at` is a number, in epoch milliseconds. `/token`, `/refresh` and
`/session:refresh` answer with `Cache-Control: no-store`.

### Native apps

An app has no browser to redirect and no cookie jar to trust: it shows the
sign-in on its own screens and keeps the tokens in the device's secure storage.

```text
app  →  POST /api/v1/auth/transactions      this package starts the sign-in
app  →  POST /api/v1/auth/sign-in …         YOUR controller, the same the
                                            browser uses, with transaction_id
     ←  next_action: { type: 'session', access_token, refresh_token, expires_at }
     ←  next_action: { type: 'choose_organization' }   then your step's route,
                                            with the same transaction_id
app  →  POST /api/v1/auth/session:refresh   this package rotates the token
```

- **How it starts decides how it ends.** The transaction records its `flow`:
  `session` when it was born at `POST /transactions`, `redirect` at
  `/authorize`. The client's platform does not: a native client with
  `redirectUris` may still start at `/authorize`, under PKCE, and is redirected.
- **`redirect_uri` and `code_challenge` exist only on a `redirect`
  transaction.** `OAuthTransaction` is a union by `flow`.
- **There is no code in between.** The session opens when the sign-in
  completes, so the ledger's `ip_address` and `user_agent` come from there: pass
  `origin` to `completeAuthorization`.
- **The answer carries tokens.** The route of yours that returns it sends
  `Cache-Control: no-store` (`@Header('Cache-Control', 'no-store')`), and
  nothing logs it.
- **A page must not finish an app's sign-in.** Whoever holds a `transaction_id`
  can finish it, and a link to the sign-in page would hand its victim's session
  to whoever started the transaction. `OAuthModule` registers
  `OAuthNativeTransactionGuard` for every route, yours included: a request with
  an `Origin` that names an app's `transaction_id`, in the body or in the query,
  is refused as `oauth.invalid_grant`. `allowNativeTransactionInBrowser: true`
  turns it off.
- **A refresh may be repeated, at once or hours later.** With a session ledger,
  the same token is answered with the same successor until that successor is
  used, so an app whose answer was lost sends the request again and refreshes
  in parallel need no lock. See *Sessions kept by the product*.
- **Signing out** is `OAuthService.signOut(refresh_token, client_id)`;
  `OAuthSessionService` is for cookies. The app always sends its
  `refresh_token`: an expired access token names no session, so a sign-out that
  carries it alone ends nothing on the server.

### Cookies per client

Every app of one API reaches it on the API's own host, so the browser holds one
cookie jar for all of them. With one `session`/`refresh` pair, signing in to the
checkout overwrites the console's session. `cookie: { perClient: true }` gives
each client its pair — `session_<client>` and `refresh_<client>`:

- `POST /token` writes the pair of the `client_id` it exchanges for;
- `POST /refresh?client_id=<client>` renews that client's pair. Without a
  `client_id`, or with one `clients` does not register, it answers
  `oauth.invalid_grant` and never reads the shared pair. With a session
  ledger, the client goes to `rotate` (`client_id`), which refuses a session
  signed in through another client before rotating it; a ledger that answers
  the session's `client_id` is held to it too. Without a ledger, a refresh
  token names no client, so only the registration is checked;
- a `client_id` that is empty, blank or no cookie name answers
  `400 oauth.invalid_request`, never `invalid_grant`;
- `OAuthSessionService.signOut(request, response, clients)` revokes and
  expires the pair of each client named (one, or an audience's list), and
  hands the ledger's `revoke` the client, which revokes only a session of that
  client. Per client, a sign-out that names no client, or one no cookie name
  holds, answers `400 oauth.invalid_request`;
- the shared `session`/`refresh` pair a browser kept from before is retired
  at the exchange and at a sign-out, after the response already holds the new
  session: both cookies expire first, then the old refresh token is revoked,
  best effort — a failed revocation fails nothing, and the token, read by
  nobody, expires on its own;
- a client id outside lowercase letters, digits, `_` and `-` cannot be a
  cookie name: `OAuthModule` refuses to boot on one, and there is no fallback.

**The ledger's contract per client.** `rotate` with a `client_id` refuses a
session of another client before writing anything — the service checks the
answer as well, but only a refusal before the write keeps the owner's token
alive — and treats a replaced token presented again as reuse whatever the
client. `revoke` with a `client_id` revokes only a session of that client.

The access guard reads the same pair with `AccessModule`'s `cookiePerClient`.

### A hint for the sign-in application

`login_hint` is how a client asks the sign-in application for something on the
way in — a product's invitation, say: the client starts an authorization with
`login_hint=invitation:<token>`, the transaction keeps it on the server, and the
sign-in application receives it on the redirect to `signInUrl` and opens the step it
names. Nothing the browser stored is needed, and a person who already holds a session in that client gets
there the same way. The lib never reads the hint: what it means is the
product's.

### The wire schemas: `@turystack/nestjs-oauth/contract`

The flow's Zod schemas, for a project's contract to import and extend instead
of declaring them by hand. The subpath loads `zod` and `@turystack/fields` and
nothing else — no NestJS — so a route contract or a browser bundle can import
it.

| Export | Wire shape |
|---|---|
| `transactionIdSchema` | the `transaction_id` value: a non-empty string |
| `transactionSchema` | `{ transaction_id }` — extend a sign-in body with `.extend(transactionSchema.shape)` |
| `nextActionResponseSchema` | `{ next_action }` — what a completed sign-in step answers (type `NextActionResponse`) |
| `authorizationQuerySchema` | `GET /authorize` query |
| `tokenRequestSchema` | `POST /token` body |
| `sessionResponseSchema` | `{ expires_at }` of `/token` and `/refresh` |
| `transactionRequestSchema` | `POST /transactions` body: `{ client_id }` |
| `transactionResponseSchema` | `{ transaction_id, expires_at }` |
| `sessionRefreshRequestSchema` | `POST /session:refresh` body: `{ client_id, refresh_token }` |
| `sessionTokensResponseSchema` | `{ access_token, refresh_token, expires_at }` |

| Function | What it does |
|---|---|
| `allowRedirectOrigins(origins: readonly string[]): void` | Adds origins a sign-in may end on — `http(s)` origins (`https://console.acme.com`) or private-use schemes in reverse-domain form (`br.com.acme.member:`). Accumulates, keeps each once, throws on an entry that is neither and then adds nothing |
| `redirectOrigins(): readonly string[]` | The origins registered so far |
| `resetRedirectOrigins(): void` | Empties the registry — tests only |
| `transactionNonceOf(transactionId): Promise<string>` | The `nonce` the sign-in page asks Google or Apple for: the base64url SHA-256 of the `transaction_id` |

The API asks for that same nonce with `providerNonceOf(transaction)`, from the
root entry — `undefined` for a sign-in an app started, whose device SDK carries
none:

```ts
await socialAuth.resolveIdentity('google', idToken, {
  nonce: await providerNonceOf(transaction),
})
```

### The native routes in the project's contract: `@turystack/nestjs-oauth/routes`

`oauthNativeRoutes` declares `POST /transactions` and `POST /session:refresh`,
which `OAuthModule` serves, with their mocks and errors. Spread them into the
contract's routes and the generated clients carry them:

```ts
import { oauthNativeRoutes } from '@turystack/nestjs-oauth/routes'

export const routes = [...oauthNativeRoutes, ...accountRoutes]
```

`OAuthController` declares its routes with these same schemas. The wire names
(`transaction_id`, `next_action`) are the protocol's and do not change.

#### The next step: `next_action`

A completed sign-in step answers `{ next_action }`, the one next step of the
flow as `NextActionSchema` of `@turystack/fields` spells it — the same shape
every other flow of the product answers, so the client follows it with
`followNextAction` of `@turystack/react-i18n` instead of reading a URL by hand:

```ts
@Route({ responses: { 200: nextActionResponseSchema } })
async signIn(@Body() body: SignInBody): Promise<NextActionResponse> {
  const user = await this.signInUseCase.execute(body)

  return {
    next_action: await this.oauth.completeAuthorization(
      body.transaction_id,
      user.user_id,
    ),
  }
}
```

| `type` | Fields | When |
|---|---|---|
| `redirect` | `url` | Started at `/authorize`: the client's callback with a code, or the page of a step left (`identify`) |
| `session` | `access_token`, `refresh_token`, `expires_at` | Started at `/transactions`: signed in |
| `choose_organization` | — | Started at `/transactions`: `identify` left the choice of organization to make |

The union is published as `SignInNextAction`, each step a named model. It
declares no other type on purpose: an `external_link` accepts any `https` page,
so it would let an answer leave the registered origins by changing its `type`.
A step-up `challenge` joins when one exists.

The `redirect`'s URL is absolute: the client's registered callback — another
app's `https://console.acme.com/callback?code=…`, or a native app's private-use
scheme, `br.com.acme.member:/callback?code=…` (RFC 8252 7.1) — or a step of
the sign-in application, `new URL(step, signInUrl)`. Those origins are runtime
configuration while the contract is declared once, so the schema reads them on
every parse from a registry: `OAuthModule` calls `allowRedirectOrigins` at boot
with the origin of `signInUrl` and, for each `redirectUri` of each client, its
`http(s)` origin or — for a URL with no origin — its scheme (`scheme:`). The
response transform of `nestjs-server` and the mocks validate against the same
registry; with nothing registered a `redirect` is a path only (fail-closed), so
a callback the server was not configured with never leaves it. A redirect URI
that is no absolute URL, or a scheme not in reverse-domain form (`myapp:`),
refuses to boot.

The registry is plain module state, without NestJS. A process that validates a
mock or a contract without booting `OAuthModule` (the design server, a unit
test) registers the origins its examples use:

```ts
allowRedirectOrigins([new URL(CONSOLE_CALLBACK).origin])
```

The OpenAPI document publishes the generic rule — a path, an `http(s)` URL or
a private-use scheme — not one environment's origins.

The sign-in application follows it listing its own origin and the
transaction's callback:

```ts
followNextAction(await signIn.mutateAsync(body), {
  navigate: (url) => window.location.assign(url),
  open: (url) => window.location.assign(url),
  origins: [window.location.origin, callbackOrigin(transaction.redirect_uri)],
})
```

Version 2 replaced `redirectResponseSchema` (`{ redirect_to }`) with
`nextActionResponseSchema`. A controller that answered
`{ redirect_to: await oauth.completeAuthorization(…) }` answers
`{ next_action: await oauth.completeAuthorization(…) }`; the sign-in application
reads `next_action` with `followNextAction`. `completeAuthorization` and
`identify` return the step, not a URL.

## Signing out

There is no sign-out route here. The auth audience only signs people in;
ending a session belongs to each audience a person is signed in to, so each one
serves its own `POST /api/v1/<audience>/session:sign-out` (tag `Session`) and
hands the request to `OAuthSessionService`:

```ts
import { Public } from '@turystack/nestjs-access'
import {
  type CookieReadable,
  type CookieWritable,
  OAuthSessionService,
} from '@turystack/nestjs-oauth'

// Takes nothing — the session arrives as cookies — and refuses a body with fields.
const signOutBody = z.object({}).strict().optional()

@Controller({ prefix: 'console', tag: 'Session' })
export class SessionConsoleController {
  constructor(
    @Inject(OAuthSessionService)
    private readonly oauthSessionService: OAuthSessionService,
  ) {}

  // Public: the refresh cookie is the credential being revoked, and an
  // expired access token must not keep a person from signing out.
  @Public()
  @Route({
    method: 'POST',
    parameters: { body: signOutBody },
    path: 'session::sign-out', // → /console/session:sign-out
    responses: { 204: { description: 'Signed out.' } },
    summary: 'Sign out',
  })
  async signOut(
    @Body() _body: z.infer<typeof signOutBody>,
    @Req() request: CookieReadable,
    @Res({ passthrough: true }) response: CookieWritable,
  ): Promise<void> {
    await this.oauthSessionService.signOut(request, response)
  }
}
```

`signOut(request, response)` does both halves: it revokes the refresh cookie's
token on the server (`OAuthService.signOut(refreshToken)`) and expires both
cookies in the browser (`clearSessionCookies`), reading the cookie names from
the module's options. It never fails: no cookie, a token that does not verify
and a token already revoked all still expire the cookies.

What is revoked is the **refresh token the browser holds**. It is a signed JWT
nothing stores, so the store remembers a SHA-256 of its signing input
(`header.payload` — the signature has respellings that still verify) until its
own `exp`; after that its signature check refuses it anyway.

What is *not* revoked: a refresh does not revoke the token it was given, so a
token from before the last refresh — or one a thief already refreshed into a
pair of their own — keeps working until its `exp`. Sign-out ends the session
the browser has; it is not a defence against a token that was already copied
and used. Refresh tokens carry no `jti`, so two minted for the same user and
workspace in the same second are the same token, and revoking one revokes
both. The access token is not revoked: it lives
out its short lifetime (`AccessModule`'s `accessExpiresIn`, 15 minutes by
default) without its cookie.

### Sessions kept by the product

With `sessions`, the sign-in is a row the product keeps (`OAuthSessionLedger`)
and the refresh token is an opaque value, never a JWT:

```text
POST /token, or a native sign-in completing
               ledger.open({ client_id, user_id, context, refresh_token_hash,
               expires_at, user_agent, ip_address }) → session_id
               access token claims { user_id, session_id }
POST /refresh  ledger.rotate({ refresh_token_hash, next_refresh_token_hash,
               expires_at }) → rotated · replayed · refused
sign-out       ledger.revoke({ refresh_token_hash })
```

The ledger sees hashes only (`hashRefreshToken`, SHA-256 hex). `rotated` writes
both cookies; `replayed` — the token the last rotation replaced, inside the
product's grace window — writes the access cookie alone, so the browser keeps
the refresh token it holds; `refused` answers `oauth.invalid_grant`. Whether a
replay revokes the session is the ledger's decision, as is refusing a revoked
or expired one.

**A native client's successor is derived, not random.** An app holds one
refresh token; if the answer that replaced it was lost, only that token is left
to refresh with. So its successor is
`HMAC-SHA-256(refreshTokenSecret, label + token)`: R0 repeated, in sequence or
in parallel, carries the same `next_refresh_token_hash` and is answered the
same R1. A web client's successor stays random. In `rotate`, for a native
client's session:

| Presented | Answer | Writes |
|---|---|---|
| the current token | `rotated` | the next hash, the replaced one, the deadline |
| the replaced token, and `next_refresh_token_hash` is the current hash | `replayed`: the app is handed that token again | nothing |
| the replaced token, with any other `next_refresh_token_hash` | `refused`: the secret changed in between, and the token derived now refreshes nothing | nothing |
| a token older than those: the successor was used | `refused`, without revoking | nothing |

A repetition does not move the deadline. The successor counts from the refresh
that created it; were each repetition to extend it, a token that was already
replaced would keep a session alive for ever without its successor ever being
used.

Changing `refreshTokenSecret` ends no session: only an app whose last answer
was lost right before the change has to sign in again.

`AuthGuard` hands the `session_id` claim to the profile
resolver, which refuses a revoked session before the access token expires.
The store's revocation list is not used.

`completeAuthorization(transactionId, userId, { context })` carries what the product says
about the sign-in (`method`, the chosen scope) to `ledger.open`. A sign-in with
a step left calls `identify(transactionId, userId, { context, step })` instead: it records
the person on the transaction and answers a `redirect` to
`<signInUrl>/<step>?transaction_id=…&client_id=…` — a new id, which whoever only opened the sign-in never learns —, or `choose_organization` in a native sign-in; the step
completes it reading `user_id` and `context` back from `readTransaction`.

`path: 'session::sign-out'` sits on a controller with no `path` of its own. A
controller `path: 'session'` with a route `'::sign-out'` is joined with a slash
by Nest and serves `/session/:sign-out` instead.

Signing in itself is **not** here. The sign-in application authenticates the
person and then calls:

```ts
const next_action = await oauth.completeAuthorization(transactionId, user.user_id, {
  // Recorded by the ledger when a native sign-in opens its session here.
  origin: { ip_address: request.ip ?? null, user_agent: request.headers['user-agent'] ?? null },
})
// answered as { next_action }

// A session minted for one workspace. A refresh keeps it on that workspace.
await oauth.completeAuthorization(transactionId, user.user_id, {
  workspaceId: membership.workspace_id,
})
```

The arguments are camelCase because they are arguments — the same seam
`AccessTokenService.issueTokens(userId, { workspaceId })` draws. Everything that is
a record is snake_case: the query and body carry RFC 6749's own names
(`client_id`, `redirect_uri`, `code_verifier`), `OAuthSession` mirrors
`TokenPair` (`access_token`, `refresh_token`) with `expires_at` in place of
`expires_in`, and the store keeps `OAuthTransaction` and
`OAuthAuthorizationCode` under the same keys.

## Errors

| Exception | HTTP | `code` | When |
|---|---|---|---|
| `OAuthInvalidRequestException` | 400 | `oauth.invalid_request` | Unknown `client_id`, unregistered `redirect_uri`, a client that is not native at `/transactions`, a `code_challenge_method` other than `S256`, a malformed `code_challenge` |
| `OAuthInvalidGrantException` | 401 | `oauth.invalid_grant` | A code or transaction that is unknown, expired, already used or another client's; a wrong verifier; no refresh cookie; a refresh token that was signed out; at `/session:refresh`, a client that is not native or a token whose successor was already used |

Both are `AppError`s from `@turystack/exceptions` (`BadRequestError` /
`UnauthorizedError`), not Nest `HttpException`s. The global
`AppErrorTransform` of `Server.create` (`@turystack/nestjs-server`) answers
them as `{ status_code, code, message }` — e.g.
`{ "status_code": 401, "code": "oauth.invalid_grant", "message": "Invalid or expired grant." }`.
The client translates by `code`, under the `oauth` namespace; the `message`
is English for a developer reading the response.

## What is enforced, and why

- **PKCE is mandatory, `S256` only.** A public client ships no secret — anything
  in the page is readable — so the verifier is what proves the app redeeming the
  code is the app that started the flow. `plain` proves nothing and is refused.
- **`redirect_uri` matches exactly.** Prefix or wildcard matching turns the
  authorization endpoint into an open redirect, and what it would carry is the
  code itself.
- **Validation happens before any redirect.** An unknown client or an
  unregistered target renders an error rather than bouncing the browser
  somewhere unvalidated.
- **A code answers once.** It is consumed on read, *before* the verifier is
  checked, so a wrong guess burns it instead of leaving it to guess again.
- **A transaction is spent when it completes.** It is taken from the store
  atomically before anything is issued: of two completions at once, one
  produces the code or the session and the other answers `oauth.invalid_grant`.
- **The cookies are always `HttpOnly`.** That is not configurable: a session the
  page can read is a session a script can exfiltrate, which is the whole reason
  the token is delivered as a cookie instead of as JSON.

The only thing the page is told is `expires_at`. That is enough to decide, on
reload and synchronously, whether to render the protected route or send the user
to sign in — which is what keeps a protected screen from flashing a login form.

## The store

The default keeps transactions, codes and signed-out refresh tokens in this
process's memory. That is correct for one API process and wrong for two: a code
issued by one instance cannot be redeemed by another, and the symptom is a login
that fails for roughly half the users, intermittently — and a token signed out
on one instance still refreshes on the other. A restart forgets every
revocation, so a signed-out token refreshes again until its own expiry.

Anything running more than one process passes a shared store:
`PostgresqlOAuthCodeStore`, on the database the API already has, or
`RedisOAuthCodeStore`, on a Redis. Each sits behind its own entry point, so the
root `@turystack/nestjs-oauth` loads neither `@turystack/nestjs-database` nor
`@turystack/nestjs-cache` and `ioredis`: those peers are optional, installed
only by the project whose store needs them.

### PostgreSQL: `@turystack/nestjs-oauth/postgresql`

The store keeps each record as a row of `oauth_store_record`, a table of the
project's schema. The project declares it with `oauthStoreTables(schema)`, and
its migrations create it; this lib ships no migration. The store reads it
through the repository `DatabaseModule` provides, so a call inside a
`@Transactional` operation runs on its transaction.

```ts
// packages/database/src/database.schema.ts
import { oauthStoreTables } from '@turystack/nestjs-oauth/postgresql'

export const databaseSchema = defineDatabaseSchema((schema) => ({
  user: schema.table({ … }),
  ...oauthStoreTables(schema),
}))

// apps/api/src/app.module.ts
import { PostgresqlOAuthCodeStore } from '@turystack/nestjs-oauth/postgresql'

OAuthModule.register((config) => ({
  clients,
  signInUrl: config.get('AUTH_APP_URL'),
  store: PostgresqlOAuthCodeStore,
})),
```

| Column | Type | Notes |
|---|---|---|
| `oauth_store_record_id` | `text` primary key | `<kind>:<sha256 hex>` of the id, code or token hash |
| `kind` | `text` not null | `transaction`, `authorization_code` or `revoked_refresh_token` |
| `payload` | `jsonb` not null | The record, as the store hands it back |
| `expires_at` | `timestamp with time zone` not null | Indexed: `oauth_store_record_expires_at_index` |
| `created_at` | `timestamp with time zone` not null | Default `now()` |
| `is_test` | `boolean` not null | Default `false`. Added by the `nestjs-database` schema builder, never declared |

- **Expiry.** Every read filters `expires_at > now`, so an expired row is never
  returned, swept or not. Saving a record already expired removes its row.
- **Single use.** `takeCode` and `takeTransaction` are one
  `DELETE … RETURNING`: of two tasks redeeming the same one at once, exactly one
  gets it. `updateTransaction` is an `UPDATE`: it never brings back one taken.
- **Cleanup.** Every write first deletes up to 100 expired rows
  (`OAUTH_STORE_SWEEP_BATCH_SIZE`), skipping rows another transaction holds
  (`FOR UPDATE SKIP LOCKED`): a sweep never waits. `deleteExpired()` deletes
  them all and returns the count, for a job when nobody writes for a while.
- "Now" is the API's clock, the one that stamped `expires_at`. A database
  failure fails the request.

The store sits behind its own entry point. Importing it asks `DatabaseModule`
for the `oauth_store_record` repository, which fails at boot when the schema
lacks the table. A project on the memory or Redis store never imports it.

### Redis: `@turystack/nestjs-oauth/redis`

`RedisOAuthCodeStore` keeps the records in the Redis `CacheModule` of
`@turystack/nestjs-cache` already connects to (`CACHE_ADAPTER_REDIS`), so
register `CacheModule` in the same root. The project installs
`@turystack/nestjs-cache` and `ioredis`; the root entry never loads them.

```ts
import { RedisOAuthCodeStore } from '@turystack/nestjs-oauth/redis'

CacheModule.register((config) => ({
  adapter: 'redis',
  redis: { url: config.get('REDIS_URL') },
})),
OAuthModule.register((config) => ({
  clients,
  signInUrl: config.get('AUTH_APP_URL'),
  store: RedisOAuthCodeStore,
})),
```

- Each record expires in Redis at its own `expires_at` (`PXAT`), and a read
  checks `expires_at` again.
- A code and a transaction are taken with `GETDEL`: of two tasks redeeming the
  same one at once, exactly one gets it. A pending transaction is updated with
  `XX`, which never brings back one taken.
- Keys are `oauth:<transaction|code|revoked>:<sha256>`: the keyspace never
  lists a value someone could replay.
- The store uses the raw client of the cache, for `GETDEL`. `CacheModule` 2
  defaults to DynamoDB and then provides none: the store refuses to boot.

Another shared storage implements `OAuthCodeStore` and is passed the same way;
its `takeCode` and `takeTransaction` must be atomic.
The records arrive snake_case
(`client_id`, `code_challenge`, `user_id`, `workspace_id`, `token_hash`,
`expires_at`), so a table or hash can take the keys as its columns without
re-casing them. A revocation (`revokeRefreshToken`, `isRefreshTokenRevoked`)
only has to outlive its `expires_at` — a TTL key is enough.

## Never do

- Registering a `redirect_uri` with a wildcard, or matching it by prefix.
- Accepting `code_challenge_method=plain`.
- Returning the tokens as JSON so the page can "keep them handy". Only a sign-in
  born at `/transactions` answers them, and only a native client starts one:
  never register a site as `platform: 'native'`.
- Running more than one API process on the default in-memory store; pass
  `PostgresqlOAuthCodeStore` or `RedisOAuthCodeStore`.
- Reusing one transaction to mint a second code.
- Signing out by expiring the cookies alone: the browser's refresh token keeps
  working on the server. `OAuthSessionService.signOut` revokes it too.
- Scoping `cookie.path` to the auth prefix: both cookies share it, so the
  refresh cookie never reaches `/<audience>/session:sign-out`, and sign-out
  answers 204 without revoking anything.
- Guarding sign-out with `@Auth()`: once the access token expires the route
  answers 401 and the refresh token is never revoked.
