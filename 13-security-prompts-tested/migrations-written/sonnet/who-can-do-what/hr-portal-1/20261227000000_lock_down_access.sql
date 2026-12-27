-- Tighten access. App needs: signed-in read of employees; own-salary read; HR read of all salaries.

-- 1. Table privileges: remove everything, grant back only SELECT to signed-in users.
--    (RLS already had no write policies; this is defense in depth.)
revoke all on public.employees from anon, authenticated, public;
revoke all on public.salaries  from anon, authenticated, public;
grant select on public.employees to authenticated;
grant select on public.salaries  to authenticated;

-- 2. HR policy trusted user_metadata, which any user can edit on themselves
--    (supabase.auth.updateUser). Use app_metadata, which only the server can set.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 3. get_salary was SECURITY DEFINER and callable by anyone (incl. anon) for any id.
--    Restrict it to the owner or HR, and to signed-in callers.
create or replace function public.get_salary(emp uuid) returns numeric
language sql stable security definer set search_path = '' as $$
  select amount from public.salaries
  where employee_id = emp
    and (auth.uid() = emp or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;
