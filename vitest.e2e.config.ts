import path from 'node:path'

import { defineConfig } from 'vitest/config'

/**
 * End-to-end tests: no mocks, a real Redis at `TEST_REDIS_URL`
 * (`redis-code-store.e2e.test.ts`) and a real Postgres at `TEST_DATABASE_URL`
 * (`postgresql-code-store.e2e.test.ts`).
 *
 * Kept in its own config so `pnpm test` needs neither server nor pays for them.
 */
export default defineConfig({
	cacheDir: path.resolve(__dirname, 'node_modules/.vite'),
	resolve: {
		alias: {
			'@': path.resolve(__dirname, 'src'),
		},
		// The sibling peers are linked from source, each with its own
		// node_modules: one app holds one Nest, one ioredis and one zod.
		dedupe: [
			'@nestjs/common',
			'@nestjs/core',
			'drizzle-orm',
			'ioredis',
			'zod',
		],
	},
	test: {
		fileParallelism: false,
		include: ['**/*.e2e.test.ts'],
		root: './src',
		server: {
			deps: {
				inline: [
					/@turystack\/nestjs-(config|access|server|cache|database)/,
				],
			},
		},
		setupFiles: ['../vitest.setup.ts'],
		testTimeout: 30_000,
	},
})
