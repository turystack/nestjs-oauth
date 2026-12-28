/**
 * The Redis store, behind its own entry point: importing it loads
 * `@turystack/nestjs-cache` (for `CACHE_ADAPTER_REDIS`) and expects `ioredis`,
 * and a project on the memory or PostgreSQL store must install neither.
 *
 * @example
 * ```ts
 * import { RedisOAuthCodeStore } from '@turystack/nestjs-oauth/redis'
 * ```
 */
export {
	OAUTH_REDIS_KEY_PREFIX,
	RedisOAuthCodeStore,
} from '@/store/redis-code-store.js'
