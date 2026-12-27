-- 1. The HR policy trusted user_metadata, which any signed-in user can edit
--    for themselves (supabase.auth.updateUser). Use app_metadata, which only
--    the service role can write.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary was SECURITY DEFINER and callable by anyone (including anon),
--    bypassing RLS to read any employee's salary. Enforce the same rules as
--    the table policies inside the function and restrict who may call it.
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
