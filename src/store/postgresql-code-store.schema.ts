import type { createSchemaBuilder } from '@turystack/nestjs-database/postgresql'
// Names drizzle-orm from this package, so the declaration of
// `oauthStoreTables` refers to the project's drizzle-orm, not to a copy inside
// nestjs-database.
import type {} from 'drizzle-orm/pg-core'

type SchemaBuilder = ReturnType<typeof createSchemaBuilder>

/** The table `PostgresqlOAuthCodeStore` reads and writes, by name. */
export const OAUTH_STORE_RECORD_TABLE = 'oauth_store_record'

/** What a row holds, one value per record the store keeps. */
export const OAUTH_STORE_RECORD_KINDS = [
	'authorization_code',
	'revoked_refresh_token',
	'transaction',
] as const

export type OAuthStoreRecordKind = (typeof OAUTH_STORE_RECORD_KINDS)[number]

/**
 * The store's table, as a table of the project's schema. The project owns
 * it: spread it into `defineDatabaseSchema`, and the migrations create it like
 * any other table. This lib ships no migration.
 *
 * One row per record in flight — an authorization waiting for the sign-in, a
 * code waiting for the exchange, a signed-out refresh token waiting for its own
 * expiry:
 *
 * - `oauth_store_record_id` — `<kind>:<SHA-256 hex of the id, code or token
 *   hash>`. The value itself is never a key: whoever lists the keys cannot
 *   replay them.
 * - `kind` — which of the three records the row is.
 * - `payload` — the record as the store hands it back.
 * - `expires_at` — the instant it stops answering. No read returns a row past
 *   it; the store sweeps those rows on every write.
 * - `created_at` — when the row was first written.
 * - `is_test` — not declared here: the schema builder of
 *   `@turystack/nestjs-database` adds it to every table (boolean, not null,
 *   default false), and the repository stamps it.
 *
 * The index on `expires_at` serves the sweep.
 *
 * @example
 * ```ts
 * export const databaseSchema = defineDatabaseSchema((schema) => ({
 *   user: schema.table({ … }),
 *   ...oauthStoreTables(schema),
 * }))
 * ```
 */
export function oauthStoreTables(schema: SchemaBuilder) {
	return {
		oauth_store_record: schema.table(
			{
				created_at: schema
					.timestamp({
						withTimezone: true,
					})
					.notNull()
					.defaultNow(),
				expires_at: schema
					.timestamp({
						withTimezone: true,
					})
					.notNull(),
				kind: schema
					.text({
						enum: OAUTH_STORE_RECORD_KINDS,
					})
					.notNull(),
				oauth_store_record_id: schema.text().primaryKey(),
				payload: schema.jsonb().notNull(),
			},
			(table) => [
				schema
					.index('oauth_store_record_expires_at_index')
					.on(table.expires_at),
			],
		),
	}
}
