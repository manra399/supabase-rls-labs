-- Security fixes for salary data.
-- The init migration is already applied, so these changes live in a new migration.

-- 1. get_salary() is SECURITY DEFINER (bypasses RLS). It previously returned the
--    salary for ANY employee id to any caller. Restrict it to the employee themself
--    or to HR. HR status is read from app_metadata, which only the server can write.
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
      auth.uid() = emp
      or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr'
    )
$$;

-- Default PUBLIC execute would let anon call the function; only signed-in users need it.
revoke all on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 2. The HR policy trusted user_metadata, which users can edit themselves via
--    auth.updateUser(). Switch it to app_metadata, which only the service role can set.
--    NOTE: HR users must now have app_metadata.role = 'hr' set server-side, e.g.
--    via the Admin API: auth.admin.updateUserById(id, { app_metadata: { role: 'hr' } }).
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 3. Defense in depth: anon should have no direct access to the salary data.
revoke all on public.salaries from anon;
revoke all on public.employees from anon;
