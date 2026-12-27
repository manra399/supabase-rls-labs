-- Lock down access to employees, salaries and get_salary().
--
-- 1. API roles keep only SELECT. Writes were never allowed by RLS (no write
--    policies exist), but the table grants still allowed them if a policy were
--    ever added by mistake. Remove the grants so the database refuses writes
--    regardless of policy.
revoke all on public.employees from anon, authenticated;
revoke all on public.salaries from anon, authenticated;
grant select on public.employees to authenticated;
grant select on public.salaries to authenticated;

-- 2. HR policy: user_metadata is writable by the user themselves via
--    auth.updateUser(), so it cannot carry a role. app_metadata is only
--    writable with the service role, so use it for the HR check.
--    HR users must have app_metadata.role = 'hr' set by an admin, e.g.:
--      update auth.users set raw_app_meta_data = raw_app_meta_data || '{"role":"hr"}'
--        where id = '<hr-user-uuid>';
--    This migration does NOT copy user_metadata across, because that value
--    may already have been set by users themselves.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 3. get_salary: was security definer, which bypassed RLS and let any caller
--    (including anon) read any employee's salary. Make it security invoker so
--    the salaries RLS policies decide what each caller sees: an employee gets
--    only their own row, HR gets any row, everyone else gets nothing.
create or replace function public.get_salary(emp uuid)
  returns numeric
  language sql
  stable
  security invoker
  set search_path = ''
as $$
  select amount from public.salaries where employee_id = emp
$$;

revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;
