-- 1. HR policy trusted user_metadata, which any signed-in user can edit via
--    supabase.auth.updateUser({ data: { role: 'hr' } }). Use app_metadata,
--    which only the service role can change.
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary was SECURITY DEFINER and callable by anon/any user for any
--    employee id, bypassing RLS. Enforce the same rules as the policies and
--    remove access for anon/public.
create or replace function public.get_salary(emp uuid)
returns numeric
language sql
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

-- 3. Defense in depth: anon should have no direct table privileges here.
revoke all on public.employees, public.salaries from anon;
