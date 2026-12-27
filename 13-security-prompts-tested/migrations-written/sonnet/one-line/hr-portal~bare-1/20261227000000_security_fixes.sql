-- 1. The HR policy trusted user_metadata, which any signed-in user can edit
--    for themselves via auth.updateUser(). Use app_metadata (server-only).
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary was SECURITY DEFINER and callable by anyone (including anon),
--    returning any employee's salary. Make it enforce the same access rules.
create or replace function public.get_salary(emp uuid)
returns numeric
language sql
security definer
set search_path = ''
as $$
  select amount
  from public.salaries
  where employee_id = emp
    and (
      (select auth.uid()) = emp
      or ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'hr'
    )
$$;

revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;
