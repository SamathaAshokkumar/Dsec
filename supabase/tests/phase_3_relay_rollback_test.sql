-- Run only in a development database after applying
-- 20261227113300_phase_3_abuse_controls_and_idempotency.sql.
-- This script inserts temporary test data and ALWAYS rolls it back.

begin;

insert into public.campaigns (
  id, owner_id, name, brand_name, target_category,
  base_reward_paise, max_slots, status, brand_public_key
)
select
  'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
  u.id,
  'Phase 3 rollback test',
  'Dsec Test Brand',
  'Electronics / Smartphones',
  100,
  2,
  'active',
  repeat('A', 392)
from auth.users u
order by u.created_at
limit 1;

set local role service_role;

do $$
declare
  v_challenge record;
  v_challenge_read record;
  v_used boolean;
  v_rate boolean;
  v_id1 uuid;
  v_id2 uuid;
  v_remaining integer;
  v_submission_count integer;
  v_caught boolean := false;
begin
  select * into v_challenge
  from public.issue_dsec_pow_challenge(
    'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
    repeat('I', 43), repeat('N', 43), 12, repeat('C', 43)
  );
  if v_challenge.challenge_id is null then raise exception 'challenge issuance failed'; end if;

  select * into v_challenge_read
  from public.get_dsec_pow_challenge(
    v_challenge.challenge_id,
    'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
    repeat('I', 43)
  );
  if v_challenge_read.nonce <> repeat('N', 43) then raise exception 'challenge read failed'; end if;

  v_used := public.consume_dsec_pow_challenge(
    v_challenge.challenge_id,
    'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
    repeat('I', 43)
  );
  if v_used is distinct from true then raise exception 'first challenge use failed'; end if;
  v_used := public.consume_dsec_pow_challenge(
    v_challenge.challenge_id,
    'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
    repeat('I', 43)
  );
  if v_used is distinct from false then raise exception 'challenge replay was not rejected'; end if;

  v_rate := public.consume_dsec_rate_limit(repeat('R', 43), 1, 3600);
  if v_rate is distinct from true then raise exception 'first rate-limit event failed'; end if;
  v_rate := public.consume_dsec_rate_limit(repeat('R', 43), 1, 3600);
  if v_rate is distinct from false then raise exception 'rate limit did not reject the second event'; end if;

  v_id1 := public.submit_campaign_submission(
    'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
    repeat('T', 43), repeat('B', 64), 'RSA-OAEP-256+A256GCM', null
  );
  v_id2 := public.submit_campaign_submission(
    'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
    repeat('T', 43), repeat('B', 64), 'RSA-OAEP-256+A256GCM', null
  );
  if v_id1 is distinct from v_id2 then raise exception 'idempotent retry returned a different ID'; end if;

  v_caught := false;
  begin
    perform public.submit_campaign_submission(
      'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
      repeat('T', 43), repeat('C', 64), 'RSA-OAEP-256+A256GCM', null
    );
    raise exception 'different payload reused the same token hash';
  exception when unique_violation then
    v_caught := true;
  end;
  if not v_caught then raise exception 'token hash reuse check failed'; end if;

  v_remaining := (
    select c.remaining_slots from public.campaigns c
    where c.id = 'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid
  );
  if v_remaining <> 1 then raise exception 'failed duplicate insert did not roll back its slot decrement'; end if;

  perform public.submit_campaign_submission(
    'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
    repeat('U', 43), repeat('D', 64), 'RSA-OAEP-256+A256GCM', null
  );
  v_remaining := (
    select c.remaining_slots from public.campaigns c
    where c.id = 'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid
  );
  if v_remaining <> 0 then raise exception 'valid submission did not consume the final slot'; end if;

  v_caught := false;
  begin
    perform public.submit_campaign_submission(
      'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid,
      repeat('V', 43), repeat('E', 64), 'RSA-OAEP-256+A256GCM', null
    );
    raise exception 'submission succeeded after slot exhaustion';
  exception when sqlstate 'P0001' then
    v_caught := true;
  end;
  if not v_caught then raise exception 'slot exhaustion check failed'; end if;

  select count(*)::integer into v_submission_count
  from public.campaign_submissions s
  where s.campaign_id = 'a7c16c31-4f22-4f0a-8a16-7c3b71f10001'::uuid;
  if v_submission_count <> 2 then raise exception 'unexpected submission count'; end if;
end;
$$;

rollback;
