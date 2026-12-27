# Phase 3 readiness and verification audit

**Audit date:** 2026-12-27  
**Repository:** `SamathaAshokkumar/Dsec`  
**Supabase project:** `iajihzaepoacbysuiasz` (Mumbai)

## Executive result

Phase 2's local matching/consent preview and the database's atomic submission foundation are present. Phase 3 is **not implemented or end-to-end usable yet**. No production submission relay, browser key management, brand inbox/decryption, shopper offer lookup, or rewards UI was found during this audit.

Do not describe an extension approval as a submission: the current extension decision handler stores `allow_local_only` / `blocked_local` in `chrome.storage.local` and returns `shared: false`. The popup correctly says that no shopping data is uploaded.

## Live project checks

| Check | Result |
|---|---|
| Supabase Edge Functions | 0 deployed |
| `campaigns` rows | 0 |
| `campaign_submissions` rows | 0 |
| `token_offers` rows | 0 |
| RLS | Enabled on all three public tables |
| `submit_campaign_submission(...)` | Exists; `SECURITY INVOKER`; execute granted to `service_role`, not `anon` or `authenticated` |
| `reserve_campaign_slot(uuid)` | Exists; `SECURITY INVOKER`; execute granted to `service_role`, not `anon` or `authenticated` |

### Verified database access boundaries

- Anonymous campaign discovery is restricted by RLS to active, unexpired campaign metadata.
- Authenticated campaign owners can read their own campaigns and encrypted submissions.
- A submission's `blind_token_hash` is not granted to authenticated clients.
- Offer read/insert policies require ownership of the campaign linked to the submission.
- The service-role-only submission RPC validates the token-hash format, encrypted payload format, algorithm label, and expiry; it decrements a slot and inserts the submission in one transaction. A failed insert rolls back the slot decrement.
- The campaign owner policy currently permits updates only while a campaign is a draft. There is no public/client-side campaign activation path, which is safer than allowing brands to self-publish without a trusted activation/funding step.

## Code inspection

Present:
- Local encrypted vault and expiry cleanup.
- Local category matching and a maximum 10-record preview.
- Local consent decisions, with no network submission.
- Public campaign metadata lookup.

Not present:
- RSA-OAEP/AES-GCM hybrid campaign-slice encryption.
- Per-campaign random token generation, hashing, and persistent local claim-token storage.
- A server-side submission relay that authenticates/rate-limits requests and invokes the atomic RPC.
- Brand browser key generation, safe private-key backup/import, or activation workflow.
- Brand inbox decryption and offer creation workflow.
- A shopper rewards lookup endpoint and extension rewards UI.

## Security blockers that must be resolved before enabling Phase 3

1. **Do not expose the service-role key.** It must exist only as a Supabase Edge Function secret. The extension and React app must never receive it.
2. **Do not deploy an unrestricted anonymous relay.** The extension currently has no shopper authentication. A public function with `verify_jwt: false` and no anti-abuse control would allow automated slot exhaustion and database spam. Add a real abuse-control design (for example, Turnstile verification plus server-enforced per-IP/per-campaign throttling and payload size limits) before accepting anonymous submissions. If shopper authentication is chosen instead, update the privacy disclosure because the relay will receive a stable account identifier.
3. **Keep the key private.** Generate RSA-OAEP-256 keys in the brand browser. Store only the SPKI public key in Supabase. Export the private PKCS#8 key only inside a password-encrypted backup (PBKDF2 + AES-GCM); never upload it, put it in localStorage, or send it to the relay. Provide a recovery warning because losing it makes old submissions unreadable.
4. **Use hybrid encryption.** Encrypt the JSON slice with a fresh AES-256-GCM key and IV, then wrap only that AES key with RSA-OAEP-256. Store a versioned, base64url envelope that fits the database's 32,768-character limit. Authenticate campaign ID and schema version as AES-GCM additional authenticated data.
5. **Make the claim-token flow explicit.** Generate a cryptographically random token per campaign submission and SHA-256 hash it locally. Keep the raw token only in extension-local storage; include it in the encrypted brand payload so the brand can associate its reply with the correct submission. The brand must never receive the hash from a browser query. The rewards endpoint should accept the raw token, hash it server-side, and return only the matching offer. Treat the hash as a per-campaign pseudonymous lookup key, **not** a blind signature or anonymity guarantee.
6. **Protect rewards lookup.** Do not grant shoppers direct table access to `blind_token_hash` or bypass RLS on `token_offers`. Use a narrowly scoped server function that performs constant-shape lookup and returns only the offer fields needed by that token.
7. **Keep approval explicit.** The UI must display the exact records and clearly distinguish “Approve & Submit” from the current “Approve locally” action. No upload may occur until the user confirms the final submission.
8. **Prevent duplicate and replay submissions.** Preserve the unique token-hash constraint and atomic slot RPC. Make retries idempotent at the relay layer and never reserve a slot separately from inserting the encrypted payload.

## Recommended implementation sequence

1. Finalize the anonymous-relay abuse-control decision and configure required secrets.
2. Add and unit-test the hybrid crypto module (encrypt/decrypt round-trip, wrong-key failure, tamper failure, invalid key, payload-size boundary, token hashing).
3. Add a protected Edge Function for submission. Validate campaign state/public key, validate envelope bounds, enforce abuse controls, and call only `submit_campaign_submission(...)`.
4. Add brand key creation/import/export and campaign-key upload while the campaign is still a draft. Keep activation behind a trusted administrative/funding action.
5. Add owner-only inbox decryption and offer creation; test cross-owner access denial.
6. Add the token-only offer lookup Edge Function and extension-local token persistence/rewards UI.
7. Run browser tests with two separate brand accounts and at least one clean extension profile; test full round-trip, cross-tenant isolation, replay, expiry, slot exhaustion, key loss/recovery, and wipe behavior.

## Test coverage limitations

The live schema, RLS policies, grants, function execution roles, and table counts were inspected directly. Previous Phase 2 mocked message-flow tests and rolled-back RPC/RLS tests are recorded in the project conversation. This audit did **not** run a real Chrome browser automation session or a real shopper-to-brand-to-shopper round-trip, because the Phase 3 components and Edge Functions do not exist yet. No test campaign or submission data was inserted into production.

**Conclusion:** The database foundation is a useful start, but calling Phase 3 “complete” or “100% end-to-end” would be inaccurate. Keep the current local-only consent behavior until the relay and its anti-abuse controls are implemented and tested.
