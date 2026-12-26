# Dsec security model — MVP boundary

## Intended data-flow guarantees
1. Supported retailer page fields are normalized by the extension content script.
2. Capture starts disabled and requires explicit opt-in from the extension popup.
3. The service worker encrypts captured signals before writing them to IndexedDB.
4. The backend stores campaign metadata only; this MVP exposes no endpoint that accepts browsing signals or decrypted payloads.
5. Users can disable capture or wipe the key and ciphertext records.

## Local record format
- AES-256-GCM with a 128-bit authentication tag.
- Fresh random 12-byte IV for every record.
- Browser-generated non-extractable CryptoKey persisted in IndexedDB.
- AAD binds record version, random record ID, category and expiry timestamp.
- Plaintext metadata on the device: random ID, category, expiry and IV.
- Maximum TTL is 60 days. A six-hour Chrome alarm removes expired records.
- Wipe removes the stored key and clears all ciphertext in one IndexedDB transaction.

## Threats not solved by this MVP
- Non-extractable CryptoKey prevents raw key export through Web Crypto; it does not prevent malicious code in the extension origin from invoking decrypt.
- Malware, compromised OS/browser profile, DevTools access, malicious extension updates or supply-chain compromise can defeat local confidentiality.
- Category and expiry metadata are plaintext on the device.
- Browser storage may be cleared or evicted.
- Retailer DOM changes can break extraction.
- No blind-signature protocol, anonymous reward wallet, escrow, payouts, anti-fraud proof or cross-campaign unlinkability protocol is implemented.
- Network timing and browser fingerprinting are not hidden by local encryption.

## Release blockers before real campaigns or money
Independent cryptographic review; formal blind-token protocol plus replay/double-claim/correlation tests; server-side rate limits and abuse controls; idempotent reward ledger; payout identity separation and India-specific legal, tax, KYC and payment-provider review; privacy/consent review; dependency scanning and penetration testing.

Do not describe this prototype as zero-knowledge, anonymous, production-grade or independently audited.
