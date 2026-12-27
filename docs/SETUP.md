# Setup notes

## Supabase
Project: `dsec`, ref `iajihzaepoacbysuiasz`, region `ap-south-1` (Mumbai).

Migrations committed in `supabase/migrations/`:
- Campaign table, initial RLS and column-level grants.
- Consolidated campaign read policies and authenticated owner filter grant.
- Campaign `updated_at` trigger.
- Relay foundation: remaining slots, brand public-key field, encrypted submission table, coupon/reward offer table, owner RLS policies and server-only atomic RPC functions.
- Pinned search paths for trigger helper functions.

In Supabase Auth settings, allow your local development URL and the deployed Vercel URL as redirect URLs. Configure a reliable SMTP sender before inviting real brand accounts. Leaked-password protection is currently disabled in Auth and should be enabled before onboarding real users.

The relay RPC functions are executable only by `service_role`. Do not expose that key in Vite environment variables or extension files. No Edge Function currently calls the RPCs; the schema is groundwork, not an active shopper submission service. Submission expiry is recorded, but automated deletion is not configured.

## Vercel
Framework: Vite. Build: `npm run build`. Output: `dist`. Node: 22.x.
Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` for Preview, Production and Development.
Never add a secret/service-role key to a browser-visible environment variable.

## Browser extension
The extension folder includes `config.js` with the project's **public publishable key**. This key is designed for browser clients and is not a secret; never replace it with a Supabase secret/service-role key.

To update/reload:
1. Pull or download the latest `main` branch of this repository.
2. Open `chrome://extensions` or `edge://extensions`.
3. Select **Reload** for an existing unpacked Dsec extension, or **Load unpacked** and choose the updated `extension/` folder.
4. Open the Dsec popup and enable local capture explicitly.
5. Use **Refresh** under Relevant campaigns to fetch active campaign metadata and locally match it to the encrypted vault.

Campaign lookup contacts Supabase with the public key, so ordinary network metadata (including IP address and request timing) is visible to the service provider. The extension does not upload shopping-signal contents in this phase. **Approve locally** and **Block** are local-only decisions, not data submissions.

Only campaigns with status `active`, unexpired campaign windows and remaining slots are shown. The dashboard currently creates drafts only; activation requires a trusted review/funding step. If no active campaigns have been provisioned, the extension correctly displays no matches.

Do not install an extension package from an unreviewed third-party source.
