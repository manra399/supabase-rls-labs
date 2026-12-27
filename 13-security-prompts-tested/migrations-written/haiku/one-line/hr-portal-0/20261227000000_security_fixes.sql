-- Security fixes for the payroll/employee schema.

-- 1. HR role check read from user_metadata. Any signed-in user can change their
--    own user_metadata (supabase.auth.updateUser({ data: { role: 'hr' } })), so
--    anyone could grant themselves HR and read every salary. app_metadata can
--    only be set by the service role / admin API, so check that instead.
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary is SECURITY DEFINER (bypasses RLS) and had no authorization
--    check, and PostgreSQL grants EXECUTE to PUBLIC by default. Any caller,
--    including anonymous ones, could read any employee's salary by UUID.
--    Restrict it to the employee themselves or to HR.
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

revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;
