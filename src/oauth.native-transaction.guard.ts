import {
	type CanActivate,
	type ExecutionContext,
	Inject,
	Injectable,
} from '@nestjs/common'

import { OAUTH_CODE_STORE, OAUTH_OPTIONS } from '@/oauth.constants.js'
import type { OAuthCodeStore, OAuthOptions } from '@/oauth.types.js'

import { OAuthInvalidGrantException } from '@/exceptions/oauth.exceptions.js'

type RequestReadable = {
	body?: unknown
	headers?: Record<string, string | string[] | undefined>
	query?: unknown
}

/** Every `transaction_id` a part of the request names, a repeated one included. */
function transactionIdsOf(part: unknown): string[] {
	if (typeof part !== 'object' || part === null) {
		return []
	}

	const named = (
		part as {
			transaction_id?: unknown
		}
	).transaction_id

	return [
		named,
	]
		.flat()
		.filter((id) => typeof id === 'string')
}

/**
 * A sign-in an app started goes on in the app alone. Without this, an attacker
 * starts the transaction and sends the victim a link to the sign-in page: the
 * victim's password completes a sign-in whose tokens answer whoever started it.
 *
 * A browser gives itself away by `Origin`, which a page can neither leave out of
 * a cross-origin or `POST` request nor change. The guard is global, so it holds
 * for every route that receives a `transaction_id`, in the body or in the
 * query, the product's own included.
 *
 * `OAuthModule` registers it; `allowNativeTransactionInBrowser` turns it off.
 */
@Injectable()
export class OAuthNativeTransactionGuard implements CanActivate {
	constructor(
		@Inject(OAUTH_OPTIONS)
		private readonly options: OAuthOptions,
		@Inject(OAUTH_CODE_STORE)
		private readonly codeStore: OAuthCodeStore,
	) {}

	async canActivate(context: ExecutionContext): Promise<boolean> {
		const isOff =
			this.options.allowNativeTransactionInBrowser === true ||
			context.getType() !== 'http'

		if (isOff) {
			return true
		}

		const request = context.switchToHttp().getRequest<RequestReadable>()

		if (request.headers?.origin === undefined) {
			return true
		}

		const ids = new Set([
			...transactionIdsOf(request.body),
			...transactionIdsOf(request.query),
		])

		for (const id of ids) {
			const transaction = await this.codeStore.readTransaction(id)

			if (transaction?.flow === 'session') {
				throw new OAuthInvalidGrantException(
					'This sign-in request expired. Start again from the application.',
				)
			}
		}

		return true
	}
}
