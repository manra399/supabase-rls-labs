-- 1. HR policy trusted user_metadata, which any signed-in user can edit via
--    supabase.auth.updateUser({ data: { role: 'hr' } }). Use app_metadata,
--    which only the service role can write.
drop policy "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 2. get_salary was SECURITY DEFINER and executable by anon/public, letting
--    anyone read any employee's salary and bypass RLS. Enforce the same rule
--    as the RLS policies and limit who can call it.
create or replace function public.get_salary(emp uuid) returns numeric
  language sql security definer set search_path = '' as $$
  select amount from public.salaries
  where employee_id = emp
    and (auth.uid() = emp or (auth.jwt() -> 'app_metadata' ->> 'role') = 'hr')
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;
