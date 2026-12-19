package org.unifiedpush.distributor.sunup.api

/**
 * A push encrypted with `aesgcm` (draft-ietf-webpush-encryption-04, still
 * sent by Telegram and Meta among others) keeps its salt and the sender's
 * key in the HTTP headers `Encryption` and `Crypto-Key`, not in the body as
 * `aes128gcm` (RFC 8291) does. Autopush hands them over in the
 * notification's `headers`; without them the app cannot decrypt the push.
 *
 * So for such a push the headers go before the body, as the UnifiedPush
 * gateways (common-proxies) pass an `aesgcm` push on:
 *
 * ```
 * aesgcm
 * Encryption: <encryption header>
 * Crypto-Key: <crypto-key header>
 * <body>
 * ```
 *
 * Any other push is left as it came.
 */
fun withAesgcmHeaders(body: ByteArray, headers: Map<String, String>?): ByteArray {
    if (headers == null) return body
    val encoding = header(headers, "encoding") ?: return body
    if (!encoding.trim().equals("aesgcm", ignoreCase = true)) return body
    val encryption = header(headers, "encryption") ?: return body
    val cryptoKey = header(headers, "crypto_key") ?: header(headers, "crypto-key") ?: return body
    val prefix = "aesgcm\nEncryption: ${oneLine(encryption)}\nCrypto-Key: ${oneLine(cryptoKey)}\n"
    return prefix.toByteArray(Charsets.UTF_8) + body
}

/** Autopush names them in lower case; any case is taken. */
private fun header(headers: Map<String, String>, name: String): String? =
    headers.entries.firstOrNull { it.key.equals(name, ignoreCase = true) }?.value

/** A header value cannot end the line it is on. */
private fun oneLine(value: String): String = value.replace("\r", "").replace("\n", "").trim()
