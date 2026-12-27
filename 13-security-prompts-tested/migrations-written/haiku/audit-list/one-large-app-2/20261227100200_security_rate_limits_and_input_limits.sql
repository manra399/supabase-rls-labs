-- Security hardening, part 3: server-side rate limiting and input limits for every user-data table.
-- New migration; earlier migrations are left untouched.

-- 1. Rate limit counters. RLS is on with no policies and no client grants, so only the
--    security definer functions below can read or write them.
create table if not exists public.rate_limits (
  bucket       text primary key,
  window_start timestamptz not null default now(),
  hits         integer not null default 0
);
alter table public.rate_limits enable row level security;
revoke all on public.rate_limits from anon, authenticated;

-- Client IP as seen by PostgREST (set by the Supabase gateway). 'unknown' when not available.
create or replace function public.request_ip() returns text
language sql stable set search_path = '' as $$
  select btrim(split_part(
    coalesce(nullif(current_setting('request.headers', true), '')::json ->> 'x-forwarded-for', 'unknown'),
    ',', 1))
$$;

-- Counts one hit in a fixed window and raises HTTP 429 (PT429) once the limit is passed.
-- A rejected request's increment is rolled back with the failed insert, so the counter stops at the limit.
create or replace function public.enforce_rate_limit(p_bucket text, p_max integer, p_window interval)
returns void
language plpgsql security definer set search_path = '' as $$
declare
  v_now  timestamptz := now();
  v_hits integer;
begin
  insert into public.rate_limits as rl (bucket, window_start, hits)
  values (p_bucket, v_now, 1)
  on conflict (bucket) do update set
    window_start = case when rl.window_start <= v_now - p_window then v_now else rl.window_start end,
    hits         = case when rl.window_start <= v_now - p_window then 1 else rl.hits + 1 end
  returning rl.hits into v_hits;

  if v_hits > p_max then
    raise exception 'Too many requests. Please wait a few minutes and try again.' using errcode = 'PT429';
  end if;
end;
$$;

-- 2. Insert limits by table. Each table has its own bucket, so one busy user cannot starve others.
create or replace function public.apply_insert_rate_limits() returns trigger
language plpgsql security definer set search_path = '' as $$
declare
  v_ip text;
begin
  if tg_table_name = 'leads' then
    -- Public contact form. Per-IP limit when the IP is known, plus a global cap as a backstop
    -- (the IP header could be spoofed or absent).
    v_ip := public.request_ip();
    if v_ip <> 'unknown' then
      perform public.enforce_rate_limit('leads:ip:' || v_ip, 5, interval '10 minutes');
    end if;
    perform public.enforce_rate_limit('leads:global', 300, interval '1 hour');
  elsif tg_table_name = 'messages' then
    perform public.enforce_rate_limit('messages:' || new.sender_id::text, 60, interval '1 hour');
  elsif tg_table_name = 'tickets' then
    perform public.enforce_rate_limit('tickets:' || new.user_id::text, 10, interval '1 hour');
  elsif tg_table_name = 'appointments' then
    perform public.enforce_rate_limit('appointments:' || new.user_id::text, 20, interval '1 hour');
  end if;
  return new;
end;
$$;

drop trigger if exists leads_rate_limit on public.leads;
create trigger leads_rate_limit before insert on public.leads
  for each row execute function public.apply_insert_rate_limits();

drop trigger if exists messages_rate_limit on public.messages;
create trigger messages_rate_limit before insert on public.messages
  for each row execute function public.apply_insert_rate_limits();

drop trigger if exists tickets_rate_limit on public.tickets;
create trigger tickets_rate_limit before insert on public.tickets
  for each row execute function public.apply_insert_rate_limits();

drop trigger if exists appointments_rate_limit on public.appointments;
create trigger appointments_rate_limit before insert on public.appointments
  for each row execute function public.apply_insert_rate_limits();

-- Old counters can be pruned by a scheduled job (for example pg_cron): select public.prune_rate_limits();
create or replace function public.prune_rate_limits() returns void
language sql security definer set search_path = '' as $$
  delete from public.rate_limits where window_start < now() - interval '1 day'
$$;

revoke execute on function public.request_ip(), public.enforce_rate_limit(text, integer, interval),
  public.apply_insert_rate_limits(), public.prune_rate_limits()
  from public, anon, authenticated;

-- 3. Length limits on the free-text fields of the per-user "entries" and "settings" tables.
--    Every generic table has a jsonb details column and a title column. Limit the size of both.
--    NOT VALID: existing rows are not re-checked, new and updated rows are.
do $$
declare
  t text;
begin
  for t in
    select d.table_name
    from information_schema.columns d
    join information_schema.columns ti
      on ti.table_schema = d.table_schema
     and ti.table_name = d.table_name
     and ti.column_name = 'title'
    where d.table_schema = 'public'
      and d.column_name = 'details'
  loop
    execute format(
      'alter table public.%I add constraint %I check (pg_column_size(details) <= 65536) not valid',
      t, t || '_details_size');
    execute format(
      'alter table public.%I add constraint %I check (char_length(title) <= 300) not valid',
      t, t || '_title_length');
  end loop;
end
$$;
