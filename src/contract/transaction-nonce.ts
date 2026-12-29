/**
 * The `nonce` a browser's sign-in asks the identity provider to put in its ID
 * token (Google, Apple): the SHA-256 of the `transaction_id`, base64url. It ties
 * the token to the sign-in that asked for it, so a token obtained by another one
 * is refused.
 *
 * The digest travels, not the id: the provider hands the nonce back inside the
 * token, and the id still completes the sign-in.
 *
 * Web Crypto alone, so the sign-in application and the API run this same
 * function; a browser has it on `https` and on `localhost`.
 *
 * @example
 * google.accounts.id.initialize({ client_id, nonce: await transactionNonceOf(transactionId) })
 */
export async function transactionNonceOf(
	transactionId: string,
): Promise<string> {
	const digest = await crypto.subtle.digest(
		'SHA-256',
		new TextEncoder().encode(transactionId),
	)

	return btoa(String.fromCharCode(...new Uint8Array(digest)))
		.replaceAll('+', '-')
		.replaceAll('/', '_')
		.replaceAll('=', '')
}
