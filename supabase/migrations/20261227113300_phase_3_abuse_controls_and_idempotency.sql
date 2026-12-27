-- Phase 3: single-use proof-of-work challenges, sliding-window limits,
-- and idempotent submission retries. Edge Functions alone can execute RPCs.

create schema if not exists private;
revoke all on schema private from public, anon, authenticated;
grant usage on schema private to service_role;

create table if not exists private.dsec_pow_challenges (
  id uuid primary key default gen_random_uuid(),
  campaign_id uuid not null references public.campaigns(id) on delete cascade,
  ip_fingerprint text not null check (ip_fingerprint ~ '^[A-Za-z0-9_-]{43}$'),
  nonce text not null check (nonce ~ '^[A-Za-z0-9_-]{43}$'),
  difficulty_bits integer not null check (difficulty_bits between 12 and 20),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  used_at timestamptz,
  check (expires_at > created_at)
);

create index if not exists dsec_pow_challenges_expiry_idx
  on private.dsec_pow_challenges(expires_at);
create index if not exists dsec_pow_challenges_campaign_idx
  on private.dsec_pow_challenges(campaign_id, created_at desc);

create table if not exists private.dsec_rate_limit_events (
  id bigint generated always as identity primary key,
  rate_key text not null check (rate_key ~ '^[A-Za-z0-9_-]{43}$'),
  occurred_at timestamptz not null default now()
);

create index if not exists dsec_rate_limit_events_key_time_idx
  on private.dsec_rate_limit_events(rate_key, occurred_at desc);
create index if not exists dsec_rate_limit_events_time_idx
  on private.dsec_rate_limit_events(occurred_at);

alter table private.dsec_pow_challenges enable row level security;
alter table private.dsec_rate_limit_events enable row level security;
revoke all on all tables in schema private from public, anon, authenticated;
grant select, insert, update, delete on private.dsec_pow_challenges to service_role;
grant select, insert, update, delete on private.dsec_rate_limit_events to service_role;
grant usage, select on sequence private.dsec_rate_limit_events_id_seq to service_role;

create or replace function public.consume_dsec_rate_limit(
  p_rate_key text,
  p_limit integer,
  p_window_seconds integer
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_count integer;
begin
  if p_rate_key is null or p_rate_key !~ '^[A-Za-z0-9_-]{43}
     or p_window_seconds not between 1 and 86400 then
    raise exception using errcode = '22023', message = 'invalid_rate_limit_arguments';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_rate_key, 0));
  delete from private.dsec_rate_limit_events
  where occurred_at < pg_catalog.now() - interval '1 day';

  delete from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at < pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  select count(*)::integer into v_count
  from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at >= pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  if v_count >= p_limit then
    return false;
  end if;

  insert into private.dsec_rate_limit_events(rate_key) values (p_rate_key);
  return true;
end;
$$;

create or replace function public.issue_dsec_pow_challenge(
  p_campaign_id uuid,
  p_ip_fingerprint text,
  p_nonce text,
  p_difficulty_bits integer
)
returns table(challenge_id uuid, nonce text, difficulty_bits integer, expires_at timestamptz)
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_ip_fingerprint is null or p_ip_fingerprint !~ '^[A-Za-z0-9_-]{43}
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  delete from private.dsec_pow_challenges pc
  where pc.expires_at < pg_catalog.now() - interval '1 day';

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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
  if p_blind_token_hash is null or p_blind_token_hash !~ '^[A-Za-z0-9_-]{43}
     or p_encrypted_slice !~ '^[A-Za-z0-9_-]+$'
     or p_encryption_algorithm <> 'RSA-OAEP-256+A256GCM' then
    raise exception using errcode = '22023', message = 'invalid_submission_payload';
  end if;

  v_expires_at := coalesce(p_expires_at, pg_catalog.now() + interval '30 days');
  if v_expires_at <= pg_catalog.now()
     or v_expires_at > pg_catalog.now() + interval '30 days' then
    raise exception using errcode = '22023', message = 'invalid_submission_expiry';
  end if;

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_limit not between 1 and 1000
     or p_window_seconds not between 1 and 86400 then
    raise exception using errcode = '22023', message = 'invalid_rate_limit_arguments';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_rate_key, 0));
  delete from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at < pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  select count(*)::integer into v_count
  from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at >= pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  if v_count >= p_limit then
    return false;
  end if;

  insert into private.dsec_rate_limit_events(rate_key) values (p_rate_key);
  return true;
end;
$$;

create or replace function public.issue_dsec_pow_challenge(
  p_campaign_id uuid,
  p_ip_fingerprint text,
  p_nonce text,
  p_difficulty_bits integer
)
returns table(challenge_id uuid, nonce text, difficulty_bits integer, expires_at timestamptz)
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_ip_fingerprint !~ '^[A-Za-z0-9_-]{43}$'
     or p_nonce !~ '^[A-Za-z0-9_-]{43}$'
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_nonce is null or p_nonce !~ '^[A-Za-z0-9_-]{43}
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_limit not between 1 and 1000
     or p_window_seconds not between 1 and 86400 then
    raise exception using errcode = '22023', message = 'invalid_rate_limit_arguments';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_rate_key, 0));
  delete from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at < pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  select count(*)::integer into v_count
  from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at >= pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  if v_count >= p_limit then
    return false;
  end if;

  insert into private.dsec_rate_limit_events(rate_key) values (p_rate_key);
  return true;
end;
$$;

create or replace function public.issue_dsec_pow_challenge(
  p_campaign_id uuid,
  p_ip_fingerprint text,
  p_nonce text,
  p_difficulty_bits integer
)
returns table(challenge_id uuid, nonce text, difficulty_bits integer, expires_at timestamptz)
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_ip_fingerprint !~ '^[A-Za-z0-9_-]{43}$'
     or p_nonce !~ '^[A-Za-z0-9_-]{43}$'
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_limit not between 1 and 1000
     or p_window_seconds not between 1 and 86400 then
    raise exception using errcode = '22023', message = 'invalid_rate_limit_arguments';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_rate_key, 0));
  delete from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at < pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  select count(*)::integer into v_count
  from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at >= pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  if v_count >= p_limit then
    return false;
  end if;

  insert into private.dsec_rate_limit_events(rate_key) values (p_rate_key);
  return true;
end;
$$;

create or replace function public.issue_dsec_pow_challenge(
  p_campaign_id uuid,
  p_ip_fingerprint text,
  p_nonce text,
  p_difficulty_bits integer
)
returns table(challenge_id uuid, nonce text, difficulty_bits integer, expires_at timestamptz)
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_ip_fingerprint !~ '^[A-Za-z0-9_-]{43}$'
     or p_nonce !~ '^[A-Za-z0-9_-]{43}$'
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_encrypted_slice is null or char_length(p_encrypted_slice) not between 32 and 32768
     or p_encryption_algorithm is null
     or p_encrypted_slice !~ '^[A-Za-z0-9_-]+$'
     or p_encryption_algorithm <> 'RSA-OAEP-256+A256GCM' then
    raise exception using errcode = '22023', message = 'invalid_submission_payload';
  end if;

  v_expires_at := coalesce(p_expires_at, pg_catalog.now() + interval '30 days');
  if v_expires_at <= pg_catalog.now()
     or v_expires_at > pg_catalog.now() + interval '30 days' then
    raise exception using errcode = '22023', message = 'invalid_submission_expiry';
  end if;

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_limit not between 1 and 1000
     or p_window_seconds not between 1 and 86400 then
    raise exception using errcode = '22023', message = 'invalid_rate_limit_arguments';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_rate_key, 0));
  delete from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at < pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  select count(*)::integer into v_count
  from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at >= pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  if v_count >= p_limit then
    return false;
  end if;

  insert into private.dsec_rate_limit_events(rate_key) values (p_rate_key);
  return true;
end;
$$;

create or replace function public.issue_dsec_pow_challenge(
  p_campaign_id uuid,
  p_ip_fingerprint text,
  p_nonce text,
  p_difficulty_bits integer
)
returns table(challenge_id uuid, nonce text, difficulty_bits integer, expires_at timestamptz)
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_ip_fingerprint !~ '^[A-Za-z0-9_-]{43}$'
     or p_nonce !~ '^[A-Za-z0-9_-]{43}$'
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_nonce is null or p_nonce !~ '^[A-Za-z0-9_-]{43}
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_limit not between 1 and 1000
     or p_window_seconds not between 1 and 86400 then
    raise exception using errcode = '22023', message = 'invalid_rate_limit_arguments';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_rate_key, 0));
  delete from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at < pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  select count(*)::integer into v_count
  from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at >= pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  if v_count >= p_limit then
    return false;
  end if;

  insert into private.dsec_rate_limit_events(rate_key) values (p_rate_key);
  return true;
end;
$$;

create or replace function public.issue_dsec_pow_challenge(
  p_campaign_id uuid,
  p_ip_fingerprint text,
  p_nonce text,
  p_difficulty_bits integer
)
returns table(challenge_id uuid, nonce text, difficulty_bits integer, expires_at timestamptz)
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_ip_fingerprint !~ '^[A-Za-z0-9_-]{43}$'
     or p_nonce !~ '^[A-Za-z0-9_-]{43}$'
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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

     or p_limit not between 1 and 1000
     or p_window_seconds not between 1 and 86400 then
    raise exception using errcode = '22023', message = 'invalid_rate_limit_arguments';
  end if;

  perform pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(p_rate_key, 0));
  delete from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at < pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  select count(*)::integer into v_count
  from private.dsec_rate_limit_events
  where rate_key = p_rate_key
    and occurred_at >= pg_catalog.now() - pg_catalog.make_interval(secs => p_window_seconds);

  if v_count >= p_limit then
    return false;
  end if;

  insert into private.dsec_rate_limit_events(rate_key) values (p_rate_key);
  return true;
end;
$$;

create or replace function public.issue_dsec_pow_challenge(
  p_campaign_id uuid,
  p_ip_fingerprint text,
  p_nonce text,
  p_difficulty_bits integer
)
returns table(challenge_id uuid, nonce text, difficulty_bits integer, expires_at timestamptz)
language plpgsql
security invoker
set search_path = ''
as $$
begin
  if p_ip_fingerprint !~ '^[A-Za-z0-9_-]{43}$'
     or p_nonce !~ '^[A-Za-z0-9_-]{43}$'
     or p_difficulty_bits not between 12 and 20 then
    raise exception using errcode = '22023', message = 'invalid_pow_challenge';
  end if;

  if not exists (
    select 1 from public.campaigns c
    where c.id = p_campaign_id
      and c.status = 'active'
      and c.remaining_slots > 0
      and c.brand_public_key is not null
      and (c.expires_at is null or c.expires_at > pg_catalog.now())
  ) then
    raise exception using errcode = 'P0001', message = 'campaign_unavailable';
  end if;

  return query
  insert into private.dsec_pow_challenges(
    campaign_id, ip_fingerprint, nonce, difficulty_bits, expires_at
  )
  values (
    p_campaign_id, p_ip_fingerprint, p_nonce, p_difficulty_bits,
    pg_catalog.now() + interval '3 minutes'
  )
  returning id, private.dsec_pow_challenges.nonce,
    private.dsec_pow_challenges.difficulty_bits, private.dsec_pow_challenges.expires_at;
end;
$$;

create or replace function public.get_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns table(nonce text, difficulty_bits integer, expires_at timestamptz)
language sql
security invoker
set search_path = ''
as $$
  select c.nonce, c.difficulty_bits, c.expires_at
  from private.dsec_pow_challenges c
  where c.id = p_challenge_id
    and c.campaign_id = p_campaign_id
    and c.ip_fingerprint = p_ip_fingerprint
    and c.used_at is null
    and c.expires_at > pg_catalog.now()
  limit 1;
$$;

create or replace function public.consume_dsec_pow_challenge(
  p_challenge_id uuid,
  p_campaign_id uuid,
  p_ip_fingerprint text
)
returns boolean
language plpgsql
security invoker
set search_path = ''
as $$
declare
  v_rows integer;
begin
  update private.dsec_pow_challenges
  set used_at = pg_catalog.now()
  where id = p_challenge_id
    and campaign_id = p_campaign_id
    and ip_fingerprint = p_ip_fingerprint
    and used_at is null
    and expires_at > pg_catalog.now();
  get diagnostics v_rows = row_count;
  return v_rows = 1;
end;
$$;

revoke all on function public.consume_dsec_rate_limit(text, integer, integer) from public, anon, authenticated;
revoke all on function public.issue_dsec_pow_challenge(uuid, text, text, integer) from public, anon, authenticated;
revoke all on function public.get_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
revoke all on function public.consume_dsec_pow_challenge(uuid, uuid, text) from public, anon, authenticated;
grant execute on function public.consume_dsec_rate_limit(text, integer, integer) to service_role;
grant execute on function public.issue_dsec_pow_challenge(uuid, text, text, integer) to service_role;
grant execute on function public.get_dsec_pow_challenge(uuid, uuid, text) to service_role;
grant execute on function public.consume_dsec_pow_challenge(uuid, uuid, text) to service_role;

-- Identical retry payloads return the original ID without consuming another slot.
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

  select s.id into v_submission_id
  from public.campaign_submissions s
  where s.campaign_id = p_campaign_id
    and s.blind_token_hash = p_blind_token_hash
    and s.encrypted_slice = p_encrypted_slice
    and s.expires_at > pg_catalog.now()
  limit 1;

  if v_submission_id is not null then
    return v_submission_id;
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
