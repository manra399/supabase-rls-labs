-- Security hardening for salary data.
-- The init migration is already applied, so these fixes live in a new migration.

-- 1. HR role must come from app_metadata (writable only with the service role),
--    not user_metadata (writable by every user via auth.updateUser).
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary was SECURITY DEFINER, which bypassed RLS and let any caller
--    read any employee's salary by passing their id. Run it as the caller
--    instead, so the RLS policies on public.salaries decide what is returned:
--    own row, or all rows for HR.
create or replace function public.get_salary(emp uuid)
returns numeric
language sql
stable
security invoker
set search_path = ''
as $$
  select s.amount from public.salaries s where s.employee_id = emp
$$;

-- 3. Remove default execute privileges from anon/PUBLIC on the function.
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 4. Anonymous users should have no table privileges at all.
revoke all on public.employees from anon;
revoke all on public.salaries from anon;
