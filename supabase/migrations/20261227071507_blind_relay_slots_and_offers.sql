-- Dsec relay foundation.
-- The blind token hash is a one-campaign pseudonymous lookup key; the raw token
-- never belongs in Postgres. The encrypted slice is opaque to the database.

alter table public.campaigns
  add column if not exists remaining_slots integer not null default 0,
  add column if not exists brand_public_key text;

update public.campaigns
set remaining_slots = max_slots;

do $$
begin
  if not exists (
    select 1 from pg_catalog.pg_constraint
    where conname = 'campaigns_remaining_slots_range'
      and conrelid = 'public.campaigns'::pg_catalog.regclass
  ) then
    alter table public.campaigns
      add constraint campaigns_remaining_slots_range
      check (remaining_slots >= 0 and remaining_slots <= max_slots);
  end if;

  if not exists (
    select 1 from pg_catalog.pg_constraint
    where conname = 'campaigns_brand_public_key_length'
      and conrelid = 'public.campaigns'::pg_catalog.regclass
  ) then
    alter table public.campaigns
      add constraint campaigns_brand_public_key_length
      check (brand_public_key is null or char_length(brand_public_key) between 32 and 8192);
  end if;
end;
$$;

create or replace function public.initialize_campaign_slots()
returns trigger
language plpgsql
as $$
begin
  if tg_op = 'INSERT' then
    new.remaining_slots := new.max_slots;
  elsif old.status = 'draft'
        and new.status = 'draft'
        and new.max_slots is distinct from old.max_slots then
    new.remaining_slots := new.max_slots;
  end if;
  return new;
end;
$$;

drop trigger if exists campaigns_initialize_slots on public.campaigns;
create trigger campaigns_initialize_slots
before insert or update of max_slots on public.campaigns
for each row
execute function public.initialize_campaign_slots();

grant select (remaining_slots, brand_public_key)
  on table public.campaigns to anon, authenticated;
grant update (brand_public_key)
  on table public.campaigns to authenticated;

create table if not exists public.campaign_submissions (
  id uuid primary key default gen_random_uuid(),
  campaign_id uuid not null references public.campaigns(id) on delete cascade,
  blind_token_hash text not null unique
    check (blind_token_hash ~ '^[A-Za-z0-9_-]{43}$'),
  encrypted_slice text not null
    check (
      char_length(encrypted_slice) between 32 and 32768
      and encrypted_slice ~ '^[A-Za-z0-9_-]+$'
    ),
  encryption_algorithm text not null
    check (encryption_algorithm = 'RSA-OAEP-256+A256GCM'),
  submitted_at timestamptz not null default pg_catalog.now(),
  expires_at timestamptz not null default (pg_catalog.now() + interval '30 days'),
  constraint campaign_submissions_expiry_after_submit
    check (expires_at > submitted_at)
);

create index if not exists campaign_submissions_campaign_time_idx
  on public.campaign_submissions(campaign_id, submitted_at desc);
create index if not exists campaign_submissions_expiry_idx
  on public.campaign_submissions(expires_at);

alter table public.campaign_submissions enable row level security;
revoke all on table public.campaign_submissions from anon, authenticated;
grant select (id, campaign_id, encrypted_slice, encryption_algorithm, submitted_at, expires_at)
  on table public.campaign_submissions to authenticated;

create policy "Campaign owners can read encrypted submissions"
  on public.campaign_submissions
  for select
  to authenticated
  using (
    exists (
      select 1
      from public.campaigns c
      where c.id = campaign_submissions.campaign_id
        and c.owner_id = (select auth.uid())
    )
  );

create table if not exists public.token_offers (
  id uuid primary key default gen_random_uuid(),
  submission_id uuid not null unique
    references public.campaign_submissions(id) on delete cascade,
  coupon_code text
    check (coupon_code is null or char_length(coupon_code) between 1 and 128),
  reward_paise integer not null default 0
    check (reward_paise between 0 and 1000000),
  status text not null default 'pending'
    check (status in ('pending', 'claimed', 'expired', 'revoked')),
  created_at timestamptz not null default pg_catalog.now(),
  expires_at timestamptz,
  constraint token_offers_has_value
    check (coupon_code is not null or reward_paise > 0)
);

create index if not exists token_offers_status_created_idx
  on public.token_offers(status, created_at desc);

alter table public.token_offers enable row level security;
revoke all on table public.token_offers from anon, authenticated;
grant select (id, submission_id, coupon_code, reward_paise, status, created_at, expires_at)
  on table public.token_offers to authenticated;
grant insert (submission_id, coupon_code, reward_paise, expires_at)
  on table public.token_offers to authenticated;

create policy "Campaign owners can read offers for their submissions"
  on public.token_offers
  for select
  to authenticated
  using (
    exists (
      select 1
      from public.campaign_submissions s
      join public.campaigns c on c.id = s.campaign_id
      where s.id = token_offers.submission_id
        and c.owner_id = (select auth.uid())
    )
  );

create policy "Campaign owners can create offers for their submissions"
  on public.token_offers
  for insert
  to authenticated
  with check (
    exists (
      select 1
      from public.campaign_submissions s
      join public.campaigns c on c.id = s.campaign_id
      where s.id = token_offers.submission_id
        and c.owner_id = (select auth.uid())
    )
  );

-- These RPCs are callable only by the trusted server-side service_role.
-- Use submit_campaign_submission for production: slot decrement + encrypted
-- submission insertion happen in one database transaction.
grant select (id, status, expires_at, remaining_slots)
  on table public.campaigns to service_role;
grant update (remaining_slots)
  on table public.campaigns to service_role;
grant select (id)
  on table public.campaign_submissions to service_role;
grant insert (campaign_id, blind_token_hash, encrypted_slice, encryption_algorithm, expires_at)
  on table public.campaign_submissions to service_role;
grant select, insert, update, delete
  on table public.token_offers to service_role;

create or replace function public.reserve_campaign_slot(p_campaign_id uuid)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update public.campaigns
  set remaining_slots = remaining_slots - 1
  where id = p_campaign_id
    and status = 'active'
    and (expires_at is null or expires_at > pg_catalog.now())
    and remaining_slots > 0;

  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.reserve_campaign_slot(uuid) from public, anon, authenticated;
grant execute on function public.reserve_campaign_slot(uuid) to service_role;

create or replace function public.submit_campaign_submission(
  p_campaign_id uuid,
  p_blind_token_hash text,
  p_encrypted_slice text,
  p_encryption_algorithm text,
  p_expires_at timestamptz default null
)
returns uuid
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_submission_id uuid;
  v_expires_at timestamptz;
begin
  if p_blind_token_hash !~ '^[A-Za-z0-9_-]{43}$'
     or char_length(p_encrypted_slice) not between 32 and 32768
     or p_encrypted_slice !~ '^[A-Za-z0-9_-]+$'
     or p_encryption_algorithm <> 'RSA-OAEP-256+A256GCM' then
    raise exception using errcode = '22023', message = 'invalid_submission_payload';
  end if;

  v_expires_at := coalesce(p_expires_at, pg_catalog.now() + interval '30 days');
  if v_expires_at <= pg_catalog.now()
     or v_expires_at > pg_catalog.now() + interval '30 days' then
    raise exception using errcode = '22023', message = 'invalid_submission_expiry';
  end if;

  update public.campaigns
  set remaining_slots = remaining_slots - 1
  where id = p_campaign_id
    and status = 'active'
    and (expires_at is null or expires_at > pg_catalog.now())
    and remaining_slots > 0;

  if not found then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  insert into public.campaign_submissions (
    campaign_id, blind_token_hash, encrypted_slice, encryption_algorithm, expires_at
  ) values (
    p_campaign_id, p_blind_token_hash, p_encrypted_slice, p_encryption_algorithm, v_expires_at
  )
  returning id into v_submission_id;

  return v_submission_id;
exception
  when unique_violation then
    raise exception using errcode = '23505', message = 'submission_token_already_used';
end;
$$;

revoke all on function public.submit_campaign_submission(uuid, text, text, text, timestamptz)
  from public, anon, authenticated;
grant execute on function public.submit_campaign_submission(uuid, text, text, text, timestamptz)
  to service_role;

comment on column public.campaigns.brand_public_key is
  'Public encryption key only. The matching private key must remain with the campaign owner.';
comment on column public.campaigns.remaining_slots is
  'Slots remaining after accepted submissions; decremented atomically by trusted server-side RPC.';
comment on table public.campaign_submissions is
  'Encrypted user-approved slices only. blind_token_hash is SHA-256 of a per-campaign random token; raw token and user identity are not stored.';
comment on table public.token_offers is
  'One brand response per encrypted submission. Token lookup is performed by trusted server-side code using blind_token_hash; this table does not expose the token hash.';
