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
Load the `extension/` folder unpacked from Chrome or Edge extension settings. Enable local capture explicitly in the popup. Do not install an extension package from an unreviewed third-party source.
