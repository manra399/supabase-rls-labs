-- 1. HR policy trusted user_metadata, which every user can edit on themselves
--    (supabase.auth.updateUser). Use app_metadata, which only the server can set.
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary is SECURITY DEFINER and was callable by anyone (including anon)
--    for any employee id. Limit it to the row's owner or HR.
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
      (select auth.uid()) = emp
      or ((select auth.jwt()) -> 'app_metadata' ->> 'role') = 'hr'
    )
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 3. Table privileges: the app only ever reads. Remove everything else so
--    access does not rest on RLS alone (no write policies exist either).
revoke all on public.employees from anon, authenticated;
revoke all on public.salaries  from anon, authenticated;
grant select on public.employees to authenticated;
grant select on public.salaries  to authenticated;
