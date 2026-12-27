-- Security hardening. Applied on top of 20261201000000_init.sql (which is left untouched).

-- 1) Trust only server-controlled role claims.
-- user_metadata can be changed by any signed-in user via supabase.auth.updateUser(),
-- so the HR check must read app_metadata, which only the service role / dashboard can write.
create or replace function public.current_app_role()
returns text language sql stable set search_path = '' as $$
  select coalesce(auth.jwt() -> 'app_metadata' ->> 'role', '')
$$;
revoke all on function public.current_app_role() from public, anon;
grant execute on function public.current_app_role() to authenticated;

drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using (public.current_app_role() = 'hr');

-- 2) Rate limiting primitive: fixed window, counted per user per bucket.
-- The table has RLS enabled and no policies, so clients cannot read or edit counters directly.
create table if not exists public.rate_limits (
  bucket       text        not null,
  subject      uuid        not null,
  window_start timestamptz not null,
  hits         integer     not null default 0,
  primary key (bucket, subject, window_start)
);
alter table public.rate_limits enable row level security;
revoke all on public.rate_limits from anon, authenticated;

-- Raises SQLSTATE P0429 when the caller exceeds p_max calls per p_window.
-- Call it from any RPC that should be throttled.
create or replace function public.check_rate_limit(
  p_bucket text,
  p_max integer,
  p_window interval default interval '1 minute'
)
returns void language plpgsql security definer set search_path = '' as $$
declare
  v_subject uuid := auth.uid();
  v_window  timestamptz;
  v_hits    integer;
begin
  if v_subject is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  v_window := date_bin(p_window, now(), timestamptz '2000-01-01 00:00:00+00');

  insert into public.rate_limits as r (bucket, subject, window_start, hits)
  values (p_bucket, v_subject, v_window, 1)
  on conflict (bucket, subject, window_start)
  do update set hits = r.hits + 1
  returning r.hits into v_hits;

  if v_hits > p_max then
    raise exception 'rate limit exceeded' using errcode = 'P0429';
  end if;
end;
$$;
revoke all on function public.check_rate_limit(text, integer, interval) from public, anon;
grant execute on function public.check_rate_limit(text, integer, interval) to authenticated;

-- 3) Harden get_salary.
-- The original SECURITY DEFINER function bypassed RLS and accepted any employee id, so any
-- signed-in user could read anyone's salary. Authorization now lives inside the function:
-- an employee may read only their own salary; HR may read any.
drop function if exists public.get_salary(uuid);
create function public.get_salary(emp uuid)
returns numeric language plpgsql security definer set search_path = '' as $$
begin
  if auth.uid() is null then
    raise exception 'not authenticated' using errcode = '42501';
  end if;

  if emp is distinct from auth.uid() and public.current_app_role() <> 'hr' then
    raise exception 'not authorized' using errcode = '42501';
  end if;

  perform public.check_rate_limit('get_salary', 30);

  return (select s.amount from public.salaries s where s.employee_id = emp);
end;
$$;
revoke all on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 4) Least privilege at the table level (RLS remains the primary control).
-- Anonymous users get nothing; signed-in users are read-only. All writes go through
-- the service role / dashboard.
revoke all on public.employees from anon;
revoke all on public.salaries from anon;
revoke insert, update, delete, truncate on public.employees from authenticated;
revoke insert, update, delete, truncate on public.salaries from authenticated;
grant select on public.employees to authenticated;
grant select on public.salaries to authenticated;

-- Operational note: HR access now requires app_metadata.role = 'hr' on each HR user.
-- Grant it with the service role, e.g.:
--   update auth.users
--     set raw_app_meta_data = coalesce(raw_app_meta_data, '{}'::jsonb) || '{"role":"hr"}'
--   where id = '<hr-user-uuid>';
