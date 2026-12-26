-- Dsec campaign metadata only. Shopping signals remain in the user's local encrypted vault.
create extension if not exists pgcrypto;
create table if not exists public.campaigns (
 id uuid primary key default gen_random_uuid(),
 owner_id uuid not null references auth.users(id) on delete cascade default auth.uid(),
 name text not null check(char_length(name) between 2 and 100),
 brand_name text not null check(char_length(brand_name) between 2 and 80),
 target_category text not null check(char_length(target_category) between 2 and 180),
 base_reward_paise integer not null default 0 check(base_reward_paise between 0 and 1000000),
 max_slots integer not null default 100 check(max_slots between 1 and 100000),
 status text not null default 'draft' check(status in ('draft','active','paused','completed')),
 expires_at timestamptz,
 created_at timestamptz not null default now(),
 updated_at timestamptz not null default now()
);
create index if not exists campaigns_owner_created_idx on public.campaigns(owner_id,created_at desc);
create index if not exists campaigns_active_idx on public.campaigns(status,expires_at) where status='active';
alter table public.campaigns enable row level security;
drop policy if exists "Public can read active campaigns" on public.campaigns;
create policy "Public can read active campaigns" on public.campaigns for select to anon,authenticated using(status='active' and (expires_at is null or expires_at>now()));
drop policy if exists "Owners can read their campaigns" on public.campaigns;
create policy "Owners can read their campaigns" on public.campaigns for select to authenticated using((select auth.uid())=owner_id);
drop policy if exists "Owners can create draft campaigns" on public.campaigns;
create policy "Owners can create draft campaigns" on public.campaigns for insert to authenticated with check((select auth.uid())=owner_id and status='draft');
drop policy if exists "Owners can update their draft campaigns" on public.campaigns;
create policy "Owners can update their draft campaigns" on public.campaigns for update to authenticated using((select auth.uid())=owner_id and status='draft') with check((select auth.uid())=owner_id and status='draft');
revoke all on table public.campaigns from anon,authenticated;
grant select(id,name,brand_name,target_category,base_reward_paise,max_slots,status,created_at,expires_at) on public.campaigns to anon;
grant select(id,name,brand_name,target_category,base_reward_paise,max_slots,status,created_at,expires_at) on public.campaigns to authenticated;
grant insert(owner_id,name,brand_name,target_category,base_reward_paise,max_slots,expires_at) on public.campaigns to authenticated;
grant update(name,brand_name,target_category,base_reward_paise,max_slots,expires_at) on public.campaigns to authenticated;
comment on table public.campaigns is 'Brand campaign metadata only. No browsing events, blind tokens, wallet identities or payment details.';
