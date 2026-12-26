-- Consolidate SELECT policies to avoid redundant permissive policy evaluation.
drop policy if exists "Owners can read their campaigns" on public.campaigns;
drop policy if exists "Public can read active campaigns" on public.campaigns;

create policy "Authenticated users can read active or owned campaigns"
  on public.campaigns
  for select
  to authenticated
  using (
    owner_id = (select auth.uid())
    or (status = 'active' and (expires_at is null or expires_at > now()))
  );

create policy "Anonymous users can read active campaigns"
  on public.campaigns
  for select
  to anon
  using (status = 'active' and (expires_at is null or expires_at > now()));

grant select (owner_id) on table public.campaigns to authenticated;
