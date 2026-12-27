-- Security hardening for salary data.
-- Applied as a new migration; the original init migration is already live and is not edited.

-- 1. HR role must come from app_metadata (writable only by the server / service role),
--    not user_metadata (writable by every signed-in user via auth.updateUser).
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary is SECURITY DEFINER (bypasses RLS), so it must enforce access itself:
--    callers may only read their own salary, unless they are HR.
create or replace function public.get_salary(emp uuid)
returns numeric
language sql
stable
security definer
set search_path = ''
as $$
  select s.amount
  from public.salaries s
  where s.employee_id = emp
    and (
      emp = (select auth.uid())
      or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr'
    )
$$;

-- Default Postgres grants EXECUTE to PUBLIC (which includes anon). Lock it down.
revoke all on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 3. Defense in depth: anon has no policies on these tables, but remove the table
--    privileges Supabase grants by default so a future mistaken policy can't expose data.
revoke all on public.salaries from anon;
revoke all on public.employees from anon;
