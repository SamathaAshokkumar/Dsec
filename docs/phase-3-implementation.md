# Dsec Phase 3 implementation notes

**Branch:** `phase-3-secure-relay`  
**Date:** 2026-12-27  
**Status:** Implementation committed to a feature branch; production deployment intentionally gated.

## What is now in the branch

### Shopper extension

- Added `extension/crypto.js`: 256-bit random claim-token generation, SHA-256/base64url hashing, hybrid encryption, and client proof-of-work solver.
- `extension/background.js` now has a separate `DSEC_SUBMIT_CAMPAIGN` operation. It re-fetches the active campaign, compares the exact signal IDs displayed in the popup, encrypts the approved preview, requests a short-lived challenge, solves it, and sends the envelope to `submit-slice`.
- The raw 256-bit claim token is **not included in the encrypted brand payload**. It is stored only in the extension's AES-GCM-protected IndexedDB secret store. The hash is sent to the relay and stored by Postgres.
- The IndexedDB vault schema is version 2. Secret items use the vault's non-extractable AES-256-GCM master key and authenticated metadata. Wiping the vault also deletes these claim tokens and pending envelopes.
- The popup now has **Campaigns** and **My Rewards** tabs. “Approve locally” was replaced with a distinct “Approve & Submit” operation. The user sees the exact records before confirming. Retrying a pending request reuses the same token and ciphertext.
- Rewards are checked in one batch request (up to 50 locally stored tokens); the endpoint hashes the tokens and returns only corresponding active offers.

### Brand console

- Added `src/lib/brand-keys.ts` for per-campaign RSA-OAEP-256 key generation, encrypted private-key backup, backup restore, IndexedDB private-key storage, and hybrid-envelope decryption.
- The brand's private key is imported into IndexedDB as a **non-extractable** CryptoKey. A recovery file (`.dsec-key`) contains the PKCS#8 private key encrypted using PBKDF2-HMAC-SHA-256 (310,000 iterations) and AES-256-GCM.
- The backup file carries the matching public key. On restore, the browser checks that the backup public key matches the campaign's public key before saving the key.
- Key preparation starts the backup download and asks the brand to confirm they saved it before the public key is attached to the campaign draft.
- The **Keys, submissions & offers** inbox queries owner-authorized encrypted submissions, decrypts in the brand browser, shows shared records and aggregate brand mentions, and creates coupon/reward offers through existing owner-scoped RLS.
- The brand never receives the shopper's raw reward token or the hash. It responds using the submission ID.

### Supabase functions and schema

- `submit-slice`: challenge issuance and submission. It uses the service-role key only inside the Edge Function, validates request/envelope size, verifies proof-of-work, consumes a single-use challenge, and invokes the atomic submission RPC.
- `claim-offer`: accepts up to 50 raw tokens over TLS, hashes them server-side, performs a narrow offer lookup, and returns matching offer fields. It does not return the token hash.
- `supabase/config.toml` marks these two functions `verify_jwt = false` because shoppers do not create Supabase accounts. The handlers require the project's publishable key header and enforce server-side challenges and rate limits. A publishable key is public; it is not an authentication mechanism.
- Migration `20261227113300_phase_3_abuse_controls_and_idempotency.sql` creates private single-use PoW challenge and sliding-window rate-limit tables, service-role-only RPCs, and an idempotent submission RPC replacement.
- Identical retries return the original submission ID without decrementing a second slot. Re-using the same token hash with a different payload is rejected.

## Encryption envelope

The serialized database value is base64url-encoded compact JSON:

```json
{
  "v": 1,
  "alg": "RSA-OAEP-256+A256GCM",
  "wrappedKey": "<RSA-OAEP wrapped 32-byte AES key>",
  "iv": "<12-byte AES-GCM IV>",
  "ciphertext": "<AES-GCM ciphertext plus tag>"
}
```

The JSON slice is encrypted with a fresh AES-256-GCM key for each submission. The AES key is wrapped by the campaign's RSA-2048 OAEP/SHA-256 public key. AES-GCM additional authenticated data is the exact UTF-8 encoding of `{"v":1,"campaign_id":"<campaign UUID>"}`. The relay checks the envelope structure, wrapped-key length, IV length, ciphertext bounds, algorithm label, and database column limit before calling the atomic RPC.

The payload contains the campaign ID, category, schema version, and no more than 10 approved records. It deliberately does not contain the raw reward token.

## Abuse protection: what it does and does not guarantee

This implementation uses **Postgres sliding-window rate limits plus a proof-of-work gate**, not Upstash. It avoids a separate Redis service but does use Supabase database compute and storage.

Current defaults:
- Challenge issue: 20 per source IP per 10 minutes, plus a global campaign-wide ceiling of 500 challenges per campaign per hour to bound challenge-table growth. Expired/used challenge rows are pruned after a short retention buffer.
- Submission: 15 per source IP per 10 minutes, plus 5 per source IP per campaign per hour, plus a global campaign-wide limit of 25 verified submission attempts per campaign per hour (configurable with `DSEC_CAMPAIGN_SUBMISSIONS_PER_HOUR`, 1–1,000).
- Reward lookup: 30 batch requests per source IP per hour, up to 50 tokens per batch.
- PoW difficulty: 12 leading zero bits by default; server configuration can set 12–18 bits to keep the client-side solver bounded. Challenges expire after 3 minutes and are single-use.

**Do not promise a fixed 300 ms solve time.** The default is 12 leading zero bits (about 4,096 SHA-256 evaluations on average), selected as a low-friction starting point. A local Node WebCrypto benchmark took about 372 ms for 4,096 sequential evaluations; real Chrome devices, especially lower-powered phones, will vary. PoW raises the cost of scripted submissions but is not proof that a human is present and does not make a distributed botnet prohibitively expensive. The global per-campaign hourly ceiling limits how quickly a distributed attacker can consume slots, but it also caps legitimate campaign throughput and can be abused to temporarily deny service to a campaign. Tune the cap to the funded campaign size and expected traffic. IP limits can also affect users behind the same NAT and can be bypassed by proxy rotation. For a commercial launch, add a managed human-verification step or another independent abuse signal and monitor campaign slot exhaustion. Idempotent retries can count against rate ceilings even though the database does not consume a second slot.

The functions currently require `cf-connecting-ip` and fail closed with HTTP 503 when the header is absent. Supabase's current documentation identifies `cf-connecting-ip` as a header set by the Supabase platform on requests, and it appears in Supabase's API Gateway request-header logging reference. The code does not trust a browser-supplied `X-Forwarded-For` value. This still needs a live deployment smoke test to confirm the actual function runtime receives the header as expected.

“No shopper login” means the shopper is not asked for an account, name, or email. It does **not** mean network anonymity: the request path and hosting provider process connection metadata such as IP address and timing. This code HMACs the IP before storing rate-limit keys and challenge bindings, but platform logs may retain connection metadata under the provider's logging/retention policies.

## Required secrets before deployment

Set these as Supabase Edge Function secrets (never in Vite environment variables, extension files, GitHub, or the browser):

- `DSEC_PUBLISHABLE_KEY`: the exact public publishable key configured in `extension/config.js`. The equality check prevents accidental cross-project calls; it is not a security boundary.
- `DSEC_POW_PEPPER`: a fresh random secret with at least 32 characters, used to HMAC IP-derived rate-limit keys.
- `DSEC_POW_DIFFICULTY_BITS`: optional integer 12–20; default is 16.
- Supabase provides `SUPABASE_URL` and `SUPABASE_SERVICE_ROLE_KEY` to Edge Functions as server-side environment variables. Confirm they exist in the target project's Edge Function runtime. Never copy the service-role key into a client.

Example secret generation (run locally; do not paste the resulting secret into chat or commit it):

```sh
openssl rand -base64 48
```

Set the result as `DSEC_POW_PEPPER` in the Supabase project secrets.

## Deployment sequence

Do **not** apply this migration to the production project or deploy the public functions until the following have been completed in a separate Supabase development branch/project:

1. Configure the required function secrets and validate the source-IP header.
2. Apply the migration and run the SQL tests for challenge single-use, rate-limit windows, slot exhaustion, idempotent retry, and duplicate-token rejection.
3. Deploy `submit-slice` and `claim-offer` to the development project.
4. Create a test brand account and draft campaign, generate/download/restore the key backup, then activate the campaign through a trusted admin process for testing.
5. Load the extension in a clean Chrome profile; verify preview matching, explicit consent, encrypted submission, brand decryption, offer insertion, and rewards lookup.
6. Test two separate brand accounts, wrong keys, tampered ciphertext, replayed challenges, expired challenges, request-size limits, IP throttling, campaign slot races, and extension wipe.
7. Only after those tests pass should a reviewed migration/function release be applied to production.

The brand UI intentionally does not activate campaigns or enable payouts. A trusted review/funding/activation process is still required. A brand must not be able to self-publish a funded campaign merely by changing client-side state.

## Verification performed

- The migration was dry-run several times in explicit transactions. PostgreSQL rejected malformed intermediate edits; every attempt rolled back before persistent schema changes. The final corrected migration executed successfully inside a transaction on the live project, followed by `ROLLBACK`.
- Inside that temporary transaction, calls were made under the actual `service_role` to verify:
  - challenge issuance and challenge retrieval;
  - first-use success and replay rejection for a PoW challenge;
  - sliding-window limiter allowing the first request and rejecting the next;
  - a successful submission and identical retry returning the same submission ID;
  - the same token hash with different ciphertext being rejected;
  - the failed duplicate insert rolling back its slot decrement;
  - the remaining slot being consumed exactly once and further submissions being rejected after exhaustion.
- The rollback test also exercised the campaign-wide challenge-quota path for a live test campaign. The generic sliding-window limiter was tested with an allow-then-reject sequence.
- The temporary campaign, challenge rows, rate-limit events, and submissions were all rolled back. A post-test live query confirmed `campaigns=0`, `campaign_submissions=0`, `token_offers=0`, and neither Phase 3 private table exists in production.
- The successful dry run also exposed and fixed missing `service_role` SELECT grants for `campaigns.brand_public_key` and the columns needed for idempotent submission and token lookup.

The service's new global campaign cap uses the same SQL sliding-window function exercised by the rollback-only rate-limit test; the Edge Function invokes it after a valid, single-use proof has been consumed.

## Remaining verification limits

- Code is on `phase-3-secure-relay` and in draft PR #1; `main` and the production Vercel deployment were not changed.
- The new database migration has **not** been applied permanently to production.
- Neither Edge Function has been deployed.
- No live campaign, submission, or offer has been inserted into production.
- GitHub Actions run #54 (`52104991377`) passed both jobs on feature commit `bb41b89c2687409abc362bfb157510289ddce6e3`: application/extension build and crypto/PoW tests, plus Deno type checks for both Edge Functions.
- A real Chrome end-to-end test has not yet been run. Browser key-backup download behavior, IndexedDB CryptoKey persistence across browser restarts, live Edge Function IP-header behavior, and the live brand-to-shopper round trip remain unverified.


## Relevant platform references

- Supabase documents that the `cf-connecting-ip` header is set by its platform: https://supabase.com/docs/guides/api/query-plans
- Supabase lists captured API Gateway request headers, including `cf-connecting-ip`: https://supabase.com/docs/guides/observability/log-field-reference
- Supabase's Edge Function authorization guide explains why `verify_jwt = false` requires the handler to own caller checks: https://supabase.com/docs/guides/functions/auth
