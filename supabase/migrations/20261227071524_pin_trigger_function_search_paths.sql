-- Pin trigger helper search paths to the system catalog only.
alter function public.set_updated_at() set search_path = '';
alter function public.initialize_campaign_slots() set search_path = '';
