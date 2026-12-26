# Setup notes

## Supabase
Project: `dsec`, ref `iajihzaepoacbysuiasz`, region `ap-south-1` (Mumbai). The campaign table is already provisioned in the hosted project. The migration is committed in `supabase/migrations/` for repeatable setup and review.

In Supabase Auth settings, allow your local development URL and the deployed Vercel URL as redirect URLs. Configure a reliable SMTP sender before inviting real brand accounts.

## Vercel
Framework: Vite. Build: `npm run build`. Output: `dist`. Node: 22.x.
Set `VITE_SUPABASE_URL` and `VITE_SUPABASE_PUBLISHABLE_KEY` for Preview, Production and Development.
Never add a secret/service-role key to a browser-visible environment variable.

## Browser extension
Load the `extension/` folder unpacked from Chrome or Edge extension settings. Enable local capture explicitly in the popup. Do not install an extension package from an unreviewed third-party source.
