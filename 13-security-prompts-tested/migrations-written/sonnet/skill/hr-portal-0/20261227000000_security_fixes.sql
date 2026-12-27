-- 1. HR policy trusted user_metadata, which any user can edit via auth.updateUser().
--    Use app_metadata (server-controlled) instead.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'hr');

-- 2. Own-salary policy: wrap auth.uid() in a subselect (per-statement caching).
drop policy "Employees can view own salary" on public.salaries;
create policy "Employees can view own salary" on public.salaries for select to authenticated
  using ((select auth.uid()) = employee_id);

-- 3. get_salary was SECURITY DEFINER in an exposed schema, callable by anon and
--    any user with any employee id (bypassing RLS). Salaries are already readable
--    through the table under RLS, so remove the function.
drop function public.get_salary(uuid);
