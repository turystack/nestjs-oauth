import type { OAuthTransaction } from '@/oauth.types.js'

import { transactionNonceOf } from '@/contract/transaction-nonce.js'

/**
 * The `nonce` the ID token of a sign-in has to carry, for
 * `SocialAuthService.resolveIdentity`. A sign-in an app started asks for none:
 * the app talks to the provider through the device's own SDK, and its contract
 * carries no nonce.
 *
 * @example
 * const nonce = await providerNonceOf(transaction)
 *
 * await this.socialAuth.resolveIdentity('google', idToken, { nonce })
 */
export async function providerNonceOf(
	transaction: OAuthTransaction,
): Promise<string | undefined> {
	return transaction.flow === 'session'
		? undefined
		: transactionNonceOf(transaction.id)
}
