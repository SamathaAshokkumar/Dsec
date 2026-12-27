# Dsec — Privacy-first shopping intent rewards

Dsec is an early-stage prototype for privacy-first shopping intent. The browser extension keeps captured signals encrypted locally. The brand console currently supports authenticated draft creation, editing and owner-scoped listing. Supabase now contains the database foundation for encrypted campaign submissions and coupon/reward offers, but the shopper-to-brand relay is not wired into the extension or dashboard yet.

## Included
- Chrome Manifest V3 extension for Amazon.in and Flipkart search/product page patterns.
- AES-256-GCM encrypted IndexedDB vault with a browser-generated non-extractable CryptoKey, fresh 96-bit IV per record, authenticated metadata and a maximum 60-day TTL.
- Opt-in capture (off by default), manual local vault wipe, six-hour expiry cleanup and active-record counting that excludes expired records.
- Sender checks for extension messages, whitelisted capture fields and bounded payload size.
- SPA URL-change detection, JSON-LD-first product/breadcrumb extraction with DOM fallbacks, and shared canonical category labels.
- Responsive brand dashboard with Supabase email OTP sign-in, owner-scoped campaign listing, draft creation and draft editing.
- Supabase RLS and column grants for campaigns, encrypted submissions and token offers.
- Atomic slot reservation and submission-insert database functions callable only by the trusted `service_role`.

## Database foundation added, but not yet connected
- `campaigns.remaining_slots` is maintained for new/draft-edited campaigns; `brand_public_key` stores a public key only.
- `campaign_submissions` stores an encrypted slice, campaign ID, expiry and a SHA-256 hash of a per-campaign random token. The raw token is not stored. The hash is not exposed to brand users through the Data API.
- `token_offers` allows a campaign owner to create one coupon/reward response for a submission.
- `submit_campaign_submission(...)` atomically decrements an active campaign's remaining slots and inserts the encrypted submission in one transaction. It is restricted to `service_role`.
- Submission expiry is set to 30 days by default, but no scheduled database purge currently deletes expired submissions or offers.
- `reserve_campaign_slot(...)` is also provided for server-side use, but the combined submission function should be preferred so a failed insert cannot consume a slot.

The extension now fetches active campaign metadata using the public Supabase publishable key and performs category matching against locally decrypted vault records. The popup displays an exact JSON preview containing up to the 10 newest matching records. Allow/Block decisions are stored locally and can be changed later.

This first consent UI is local-only: approving does not send the preview, create a submission or reserve a slot. The extension's campaign metadata request does contact Supabase and therefore exposes normal request metadata such as the user's IP address and request timing to the service provider. Shopping signal contents remain local.

No Edge Function/API currently calls the submission RPCs. The extension does not yet create blind tokens, encrypt slices to a brand public key, submit encrypted slices or poll offers.

## Not implemented
A cryptographic blind-signature or unlinkable-token protocol; production campaign activation/review/funding; brand key generation, storage and rotation; campaign matching and consent preview; shopper submissions; brand-side decryption/inbox UI; offer polling/claiming; escrow, a reward ledger or real-money payouts; anti-bot proof, rate limiting or a production fraud system. Do not process real rewards or money using this build. These parts need a separately reviewed cryptographic protocol, abuse controls, compliance review and independent security assessment.

## Local setup
1. Install Node.js 22.12+ and npm.
2. Copy `.env.example` to `.env.local`.
3. Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` from the Dsec Supabase project.
4. Run `npm install`, then `npm run dev`.
5. Run `npm run build` to verify the production bundle.

Only the Supabase publishable key belongs in browser code. Never place a secret/service-role key in a `VITE_*` variable, extension file or source control.

## Load the extension
1. Open `chrome://extensions` or `edge://extensions`.
2. Enable Developer mode and select **Load unpacked**.
3. Select the `extension/` folder.
4. Open the Dsec popup and explicitly enable local capture.
5. Use **Wipe local vault** to delete the local encryption key and records.

The extension currently supports selected Amazon.in and Flipkart page patterns. Checkout/payment paths are excluded. Retailer DOM and JSON-LD changes can break extraction and require retesting; SPA detection is a polling/observer fallback, not a guarantee for every site update.

## Security
Read [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). Local encryption protects stored records at rest, not against a compromised browser profile, OS, malicious extension update, DevTools access, or malicious code executing in the extension origin. A non-extractable key is not protection against code that can invoke decryption.

The token hash in the database is a high-entropy pseudonymous lookup key, not a cryptographic blind signature. It does not, by itself, prove humanity, hide network metadata, prevent backend-side correlation, or make a user anonymous.

## Deployment
Vercel project: `dsec`. Build: `npm run build`; output: `dist`; Node.js 22.x. Configure the two public Vite environment variables in Vercel for Preview and Production.

**Status:** development prototype; not independently audited; no real rewards or payouts.
