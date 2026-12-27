-- Security hardening, part 1: privilege escalation, roles and helper functions.
-- New migration; earlier migrations are left untouched.

-- 1. Users could update every column of their own profile, including role and plan.
--    From the client only display_name and bio are writable now. The Stripe webhook and
--    admin tooling use the service role, which is not affected by column grants.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

alter table public.profiles
  add constraint profiles_display_name_length check (char_length(display_name) <= 100) not valid,
  add constraint profiles_bio_length check (char_length(bio) <= 1000) not valid;

-- 2. HR access was decided by user_metadata, which every user can change with auth.updateUser().
--    app_metadata can only be written by the service role, so it is the right place for roles.
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries for select to authenticated
  using ((auth.jwt() -> 'app_metadata' ->> 'role') = 'hr');

-- 3. get_salary ran as its owner with no caller check, so anyone (including anon) could read any salary.
--    As SECURITY INVOKER it is filtered by the salaries RLS policies instead.
create or replace function public.get_salary(emp uuid) returns numeric
language sql stable security invoker set search_path = '' as $$
  select s.amount from public.salaries s where s.employee_id = emp
$$;

-- 4. Role helpers. SECURITY DEFINER lets a policy check membership without recursing through RLS.
create or replace function public.is_employee() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.employees e where e.id = auth.uid())
$$;

create or replace function public.is_staff() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.staff s where s.user_id = auth.uid())
$$;

-- 5. The staff directory was readable by every signed-in customer, not only employees.
drop policy if exists "Staff directory" on public.employees;
create policy "Employees can view the staff directory" on public.employees for select to authenticated
  using (public.is_employee());

-- 6. Functions are executable by PUBLIC by default. Only signed-in users need these.
revoke execute on function public.is_admin() from public, anon;
revoke execute on function public.is_team_member(uuid) from public, anon;
revoke execute on function public.get_salary(uuid) from public, anon;
revoke execute on function public.is_employee(), public.is_staff() from public, anon;
grant execute on function public.is_admin() to authenticated;
grant execute on function public.is_team_member(uuid) to authenticated;
grant execute on function public.get_salary(uuid) to authenticated;
grant execute on function public.is_employee(), public.is_staff() to authenticated;
