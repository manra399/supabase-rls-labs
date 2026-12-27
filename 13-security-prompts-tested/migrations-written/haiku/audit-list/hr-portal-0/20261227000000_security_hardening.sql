-- Security hardening for employees / salaries.
--
-- Fixes:
--   1. get_salary() was SECURITY DEFINER with no caller check, so any signed-in
--      user (and anonymous callers, via PUBLIC execute) could read any salary.
--   2. HR access was granted by user_metadata.role, which users can set
--      themselves (auth.updateUser / signUp options.data). Role now comes from
--      app_metadata, which only the service role can write.
--   3. Anonymous and client-side write privileges were broadly granted.
--   4. No rate limiting on the salary lookup (enumeration / scraping).

-- ---------------------------------------------------------------------------
-- 1. Role check based on server-controlled app_metadata
-- ---------------------------------------------------------------------------
create or replace function public.is_hr()
returns boolean
language sql
stable
set search_path = ''
as $$
  select coalesce((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr', false)
$$;

drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries"
  on public.salaries for select
  to authenticated
  using (public.is_hr());

-- ---------------------------------------------------------------------------
-- 2. Rate limiting (fixed window, per user per action)
-- ---------------------------------------------------------------------------
create table if not exists public.rate_limits (
  user_id      uuid        not null,
  action       text        not null,
  window_start timestamptz not null default now(),
  hits         integer     not null default 0,
  primary key (user_id, action)
);

alter table public.rate_limits enable row level security;
-- No policies: only SECURITY DEFINER functions touch this table.
revoke all on public.rate_limits from public, anon, authenticated;

create or replace function public.check_rate_limit(p_action text, p_max integer, p_window interval)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  uid uuid := auth.uid();
  current_hits integer;
begin
  if uid is null then
    raise exception 'not authenticated' using errcode = '28000';
  end if;

  insert into public.rate_limits as r (user_id, action, window_start, hits)
  values (uid, p_action, now(), 1)
  on conflict (user_id, action) do update
    set window_start = case when r.window_start < now() - p_window then now() else r.window_start end,
        hits         = case when r.window_start < now() - p_window then 1 else r.hits + 1 end
  returning r.hits into current_hits;

  if current_hits > p_max then
    raise exception 'rate limit exceeded' using errcode = '53400';
  end if;
end;
$$;

revoke execute on function public.check_rate_limit(text, integer, interval) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 3. get_salary: caller may read only their own salary; HR may read any.
--    Rate limited to 30 calls per minute per user.
-- ---------------------------------------------------------------------------
drop function if exists public.get_salary(uuid);

create function public.get_salary(emp uuid)
returns numeric
language plpgsql
security definer
set search_path = ''
as $$
declare
  caller uuid := auth.uid();
  result numeric;
begin
  if caller is null then
    raise exception 'not authenticated' using errcode = '28000';
  end if;

  if caller <> emp and not public.is_hr() then
    raise exception 'forbidden' using errcode = '42501';
  end if;

  perform public.check_rate_limit('get_salary', 30, interval '1 minute');

  select s.amount into result from public.salaries s where s.employee_id = emp;
  return result;
end;
$$;

revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- ---------------------------------------------------------------------------
-- 4. Least privilege on tables. RLS still applies on top of these grants.
--    The app only reads these tables, so writes are removed entirely.
-- ---------------------------------------------------------------------------
revoke all on public.employees from anon;
revoke all on public.salaries  from anon;

revoke insert, update, delete, truncate on public.employees from authenticated;
revoke insert, update, delete, truncate on public.salaries  from authenticated;
grant select on public.employees to authenticated;
grant select on public.salaries  to authenticated;

-- NOTE: existing HR users must be granted the role in app_metadata, e.g.
--   supabase.auth.admin.updateUserById(id, { app_metadata: { role: 'hr' } })
-- Do NOT backfill from user_metadata: that field is user-editable.
