-- Maintain the campaign modification timestamp on every update.
create or replace function public.set_updated_at()
returns trigger
language plpgsql
as $$
begin
  new.updated_at = pg_catalog.now();
  return new;
end;
$$;

drop trigger if exists campaigns_set_updated_at on public.campaigns;
create trigger campaigns_set_updated_at
before update on public.campaigns
for each row
execute function public.set_updated_at();

-- The authenticated brand console displays this field for its own campaigns.
grant select (updated_at) on table public.campaigns to authenticated;
