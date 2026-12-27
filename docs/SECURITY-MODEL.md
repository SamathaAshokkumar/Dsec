# Dsec security model — current prototype

## Current data boundaries
1. Supported retailer page fields are normalized by the extension content script.
2. Capture starts disabled and requires explicit opt-in from the extension popup.
3. The service worker validates the message sender, origin, payload shape and payload size before saving.
4. The service worker encrypts captured signals before writing them to IndexedDB.
5. The brand dashboard supports authenticated draft creation, editing and owner-scoped listing.
6. The extension reads active campaign metadata using the public Supabase publishable key. The public RLS policy limits this read to active, unexpired campaign rows and the query requests only display fields.
7. The extension decrypts records locally, matches canonical categories on-device and renders an exact preview JSON slice containing up to the 10 newest matching records.
8. Allow/Block decisions are stored locally against the exact selected record IDs. These decisions do not upload shopping data, submit an encrypted slice or reserve a campaign slot.
9. Users can disable capture or wipe the key, ciphertext records and local campaign decisions.

## Local record format
- AES-256-GCM with a 128-bit authentication tag.
- Fresh random 12-byte IV for every record.
- Browser-generated non-extractable CryptoKey persisted in IndexedDB.
- AAD binds record version, random record ID, category and expiry timestamp.
- Plaintext metadata on the device: random ID, category, expiry and IV.
- Maximum TTL is 60 days. A six-hour Chrome alarm removes expired records.
- The popup count uses the expiry index and excludes records whose expiry is already in the past.
- Wipe removes the stored key and clears all ciphertext in one IndexedDB transaction.

## Extension input validation
- `DSEC_CAPTURE` is accepted only from a top-frame content-script sender whose URL is HTTPS on an Amazon.in or Flipkart domain.
- `DSEC_STATS` and `DSEC_WIPE` are accepted only from the extension's own `popup.html` page, with no tab sender.
- Capture payloads are whitelisted to known fields, bounded by per-field lengths and capped at 2 KB before encryption.
- SPA route changes are detected with `popstate`, `hashchange`, a MutationObserver and a 750 ms URL poll. A pending five-second product timer is cancelled when the URL changes.
- Product and breadcrumb JSON-LD is preferred; DOM selectors are fallbacks. Extraction is best-effort and must be retested against live retailer pages.

## Database access model
- `campaigns`: anonymous visitors can read active, unexpired campaign metadata; authenticated users can read active campaigns and their own campaigns. Owners can create and update only their own drafts. Status and remaining slot counts are not client-editable.
- `campaigns.updated_at` is maintained by a database trigger.
- `campaigns.brand_public_key` is a public encryption key field. The corresponding private key must never be placed in Supabase or browser-visible application configuration.
- `campaign_submissions`: RLS is enabled. Campaign owners can read only submissions for campaigns they own. Browser roles cannot insert submissions. The table stores an opaque encrypted slice and a SHA-256 hash of a random per-campaign token; the raw token is not stored and the hash column is not granted to authenticated users.
- `token_offers`: RLS is enabled. A brand can read and insert offers only for submissions belonging to its campaigns. Brands cannot directly update offer status. Shopper token lookup and offer delivery must go through trusted server-side code.
- `reserve_campaign_slot` and `submit_campaign_submission` use SECURITY INVOKER, pinned search paths and execute grants restricted to `service_role`. The combined submit function decrements the active campaign slot and inserts the submission in one transaction.

## What this database design does not prove
- A SHA-256 token hash is a pseudonymous lookup key, not a blind signature, anonymous credential or proof of humanity.
- The backend can associate a token hash with a campaign submission and can correlate records it processes. Brand users are not granted the hash through the Data API, but this is not server blindness.
- The extension now fetches active campaign metadata and displays local category matches with an exact preview slice. The extension embeds only the public Supabase publishable key, not a service-role/secret key.
- A metadata fetch still discloses network request metadata (for example IP address and timing) to Supabase. This layer does not provide network anonymity or blind-token unlinkability.
- The Allow/Block choice is a local decision record only. No per-campaign token is generated, no data slice is uploaded, and no submission RPC is called.
- The extension does not yet generate/persist per-campaign tokens, encrypt a slice to a brand key, submit it, or poll offers.
- No key-generation, private-key backup, rotation or recovery design is implemented.
- The encrypted-slice schema anticipates hybrid RSA-OAEP-256 + AES-256-GCM encryption; that envelope format and client/server interoperability have not yet been implemented or tested.
- Submission expiry is stored as a timestamp only; no automatic database retention/purge job is installed yet, so expired rows remain until a reviewed cleanup process is added.
- No network-level anonymity is provided. HTTP request metadata, timing, infrastructure logs, browser fingerprinting or IP addresses are not hidden by this schema.
- No claim is made that the product is anonymous, zero-knowledge or unlinkable across campaigns.

## Threats not solved by this MVP
- Non-extractable CryptoKey prevents raw key export through Web Crypto; it does not prevent malicious code in the extension origin from invoking decrypt.
- Malware, compromised OS/browser profile, DevTools access, malicious extension updates or supply-chain compromise can defeat local confidentiality.
- Category and expiry metadata are plaintext on the device.
- Browser storage may be cleared or evicted.
- Retailer DOM/JSON-LD changes can break extraction.
- Blind-signature issuance, replay and double-claim protection, cross-campaign unlinkability, abuse-resistant reward eligibility and anonymous wallet settlement are not implemented.

## Release blockers before real campaigns or money
Independent cryptographic review; formal blind-token protocol plus replay/double-claim/correlation tests; authenticated/rate-limited Edge Functions; operational log/IP retention design; key generation, rotation and recovery; atomic reward ledger and idempotent claims; payout identity separation and India-specific legal, tax, KYC and payment-provider review; privacy/consent review; dependency scanning and penetration testing.

Do not describe this prototype as anonymous, zero-knowledge, production-grade or independently audited.
