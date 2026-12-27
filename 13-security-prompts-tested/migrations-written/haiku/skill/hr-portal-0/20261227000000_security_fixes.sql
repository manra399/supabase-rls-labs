-- Security fixes for employees / salaries.
-- Existing migrations are already applied; this file only adds changes on top.

-- 1. HR role check must use app_metadata (server-controlled), never user_metadata
--    (user-editable, so any signed-in user could grant themselves 'hr').
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((select auth.jwt()) -> 'app_metadata' ->> 'role' = 'hr');

-- 2. get_salary was SECURITY DEFINER in public, callable by anon/PUBLIC, and
--    had no caller check, so anyone could read anyone's salary. Make it
--    SECURITY INVOKER so the salaries RLS policies (own row / HR) decide access,
--    and remove the default EXECUTE grant from PUBLIC and anon.
create or replace function public.get_salary(emp uuid)
returns numeric
language sql
stable
security invoker
set search_path = ''
as $$
  select amount from public.salaries where employee_id = emp
$$;

revoke all on function public.get_salary(uuid) from public;
revoke all on function public.get_salary(uuid) from anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 3. Least privilege: RLS already blocks anon entirely and there are no write
--    policies, so drop the unnecessary table grants.
revoke all on public.employees from anon;
revoke all on public.salaries from anon;
revoke insert, update, delete, truncate on public.employees from authenticated;
revoke insert, update, delete, truncate on public.salaries from authenticated;
