-- Security fixes for the employees / salaries schema.

-- 1. HR policy trusted user_metadata, which any signed-in user can edit via
--    supabase.auth.updateUser({ data: { role: 'hr' } }) and then read every salary.
--    Authorization must use app_metadata, which only the server (service role / admin API) can set.
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select
  to authenticated
  using (((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary was SECURITY DEFINER in public: it bypassed RLS, trusted the caller-supplied
--    `emp` argument, and was executable by anon (PUBLIC). Any visitor could read anyone's salary.
--    Run it as the caller instead so the salaries RLS policies decide who sees what.
alter function public.get_salary(uuid) security invoker;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 3. Least privilege: API roles should only read. RLS has no write policies on these tables,
--    but the default grants still allow INSERT/UPDATE/DELETE/TRUNCATE attempts. Remove them.
revoke all on public.salaries from anon, authenticated;
grant select on public.salaries to authenticated;

revoke all on public.employees from anon, authenticated;
grant select on public.employees to authenticated;
