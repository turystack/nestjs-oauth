/**
 * The PostgreSQL store, behind its own entry point: importing it asks
 * `DatabaseModule` for the `oauth_store_record` repository, and a project on
 * the memory or Redis store must neither declare that table nor install
 * `@turystack/nestjs-database`.
 *
 * @example
 * ```ts
 * import {
 *   oauthStoreTables,
 *   PostgresqlOAuthCodeStore,
 * } from '@turystack/nestjs-oauth/postgresql'
 * ```
 */
export {
	OAUTH_STORE_SWEEP_BATCH_SIZE,
	PostgresqlOAuthCodeStore,
} from '@/store/postgresql-code-store.js'
export {
	OAUTH_STORE_RECORD_KINDS,
	OAUTH_STORE_RECORD_TABLE,
	type OAuthStoreRecordKind,
	oauthStoreTables,
} from '@/store/postgresql-code-store.schema.js'
