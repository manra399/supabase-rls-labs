-- 1. HR policy trusted user_metadata, which any signed-in user can edit
--    (supabase.auth.updateUser({ data: { role: 'hr' } })). Use app_metadata,
--    which is only writable server-side.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((select auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. Own-salary policy: cache auth.uid() per statement.
drop policy "Employees can view own salary" on public.salaries;
create policy "Employees can view own salary" on public.salaries
  for select to authenticated
  using ((select auth.uid()) = employee_id);

-- 3. get_salary was SECURITY DEFINER in public and executable by anon/authenticated,
--    so anyone could read any employee's salary by uuid, bypassing RLS.
--    The salaries RLS policies already cover the legitimate use cases.
drop function public.get_salary(uuid);
