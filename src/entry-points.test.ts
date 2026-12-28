import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'

/**
 * Each optional store sits behind its own entry point, so a project on the
 * memory or PostgreSQL store installs neither `@turystack/nestjs-cache` nor
 * `ioredis`. These tests load each entry on a fresh module graph in which both
 * packages only record that something imported them.
 */
let loaded: string[] = []

beforeEach(() => {
	loaded = []
	vi.resetModules()
	vi.doMock('@turystack/nestjs-cache', () => {
		loaded.push('@turystack/nestjs-cache')

		return {
			CACHE_ADAPTER_REDIS: Symbol('CACHE_ADAPTER_REDIS'),
		}
	})
	vi.doMock('ioredis', () => {
		loaded.push('ioredis')

		return {}
	})
})

afterEach(() => {
	vi.doUnmock('@turystack/nestjs-cache')
	vi.doUnmock('ioredis')
})

describe('entry points', () => {
	it('the root entry loads neither @turystack/nestjs-cache nor ioredis', async () => {
		const root = await import('@/index.js')

		expect(loaded).toEqual([])
		expect(root).not.toHaveProperty('RedisOAuthCodeStore')
		expect(root).not.toHaveProperty('OAUTH_REDIS_KEY_PREFIX')
	})

	it('the redis entry is the one that loads @turystack/nestjs-cache', async () => {
		const redis = await import('@/redis.js')

		expect(loaded).toContain('@turystack/nestjs-cache')
		expect(redis.RedisOAuthCodeStore).toBeTypeOf('function')
		expect(redis.OAUTH_REDIS_KEY_PREFIX).toBe('oauth')
	})
})
