# Dsec — Privacy-first shopping intent rewards

Dsec is an early-stage prototype for privacy-first shopping intent. Normalized shopping signals are encrypted on a user's browser; the backend currently stores brand campaign metadata only. Extension capture starts disabled and requires explicit opt-in.

## MVP included
- Chrome Manifest V3 extension for Amazon.in and Flipkart search/product pages.
- AES-256-GCM encrypted IndexedDB vault with a browser-generated non-extractable CryptoKey, fresh 96-bit IV per record, authenticated metadata and a maximum 60-day TTL.
- Six-hour expiry cleanup and manual local vault wipe.
- Responsive brand dashboard with Supabase email OTP sign-in.
- Draft campaign creation and campaign listing.
- Supabase migration with RLS and restricted grants.

## Not implemented
Blind signatures, a production unlinkable-token protocol, anonymous reward redemption, escrow, real-money payouts, campaign reservation endpoints, anti-bot proof, or a production fraud system. Do not process real rewards or money using this build. Those parts need a separately reviewed cryptographic protocol, abuse controls, compliance review and independent security assessment.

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

The extension currently supports selected Amazon.in and Flipkart search/product page patterns. Checkout/payment paths are excluded. Retailer DOM changes can break extraction and require retesting.

## Security
Read [docs/SECURITY-MODEL.md](docs/SECURITY-MODEL.md). Local encryption protects stored records at rest, not against a compromised browser profile, OS, malicious extension update, DevTools access, or malicious code executing in the extension origin. A non-extractable key is not protection against code that can invoke decryption.

## Deployment
Vercel project: `dsec`. Build: `npm run build`; output: `dist`; Node.js 22.x. Configure the two public Vite environment variables in Vercel for Preview and Production.

**Status:** development prototype; not independently audited; no real rewards or payouts.
