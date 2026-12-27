-- Lock down access to employees, salaries and get_salary().
--
-- Findings this migration closes (see the access table in the write-up):
--  1. Supabase grants anon/authenticated full table privileges by default.
--     TRUNCATE is not filtered by RLS, so anyone could empty both tables.
--  2. get_salary() is SECURITY DEFINER with no caller check, and functions
--     are executable by PUBLIC by default, so anon could read any salary.
--  3. The HR policy trusts user_metadata.role, which a signed-in user can
--     set on themselves with auth.updateUser({ data: { role: 'hr' } }).
--     app_metadata can only be changed by the service role / admins.

-- 1. Table privileges: start from nothing, then re-grant only what the app
--    reads. RLS policies still decide which rows come back.
revoke all on public.employees from anon, authenticated;
revoke all on public.salaries from anon, authenticated;

grant select on public.employees to authenticated;  -- "Staff directory" policy
grant select on public.salaries to authenticated;   -- own-row and HR policies

-- 2. HR role must come from server-controlled app_metadata.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 3. get_salary(): it bypasses RLS (SECURITY DEFINER), so it must apply the
--    same rule itself: the caller may read their own salary, or is HR.
--    Signature is unchanged, so supabase.rpc('get_salary', { emp }) still works.
create or replace function public.get_salary(emp uuid)
returns numeric
language sql
security definer
set search_path = ''
stable
as $$
  select s.amount
  from public.salaries s
  where s.employee_id = emp
    and (auth.uid() = emp or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;

revoke all on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;
