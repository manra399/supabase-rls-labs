-- Security hardening.

-- 1. Roles live in a table only service_role/admins can write.
--    (user_metadata is editable by every user via supabase.auth.updateUser,
--    so the old "HR can view salaries" policy let anyone grant themselves HR.)
create table if not exists public.user_roles (
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('hr')),
  primary key (user_id, role)
);
alter table public.user_roles enable row level security;
revoke all on public.user_roles from anon, authenticated;
grant select on public.user_roles to authenticated;
create policy "Users can read own roles" on public.user_roles
  for select to authenticated using (user_id = (select auth.uid()));
-- No insert/update/delete policies: roles can only be assigned with the service role / SQL editor.

create or replace function public.is_hr() returns boolean
language sql stable security definer set search_path = '' as $$
  select exists (select 1 from public.user_roles where user_id = (select auth.uid()) and role = 'hr')
$$;
revoke execute on function public.is_hr() from public, anon;
grant execute on function public.is_hr() to authenticated;

-- 2. Replace the spoofable HR policy.
drop policy if exists "HR can view salaries" on public.salaries;
create policy "HR can view salaries" on public.salaries
  for select to authenticated using (public.is_hr());

-- Use initPlan-cached auth.uid() in the own-salary policy.
drop policy if exists "Employees can view own salary" on public.salaries;
create policy "Employees can view own salary" on public.salaries
  for select to authenticated using ((select auth.uid()) = employee_id);

-- 3. get_salary was SECURITY DEFINER and callable by anyone (incl. anon) for any uuid,
--    bypassing RLS. Restrict to the caller's own row or HR.
create or replace function public.get_salary(emp uuid) returns numeric
language sql stable security definer set search_path = '' as $$
  select amount from public.salaries
  where employee_id = emp
    and (emp = (select auth.uid()) or public.is_hr())
$$;
revoke execute on function public.get_salary(uuid) from public, anon;
grant execute on function public.get_salary(uuid) to authenticated;

-- 4. Least privilege: no anonymous access, read-only for signed-in users.
revoke all on public.employees, public.salaries from anon;
revoke insert, update, delete, truncate on public.employees, public.salaries from authenticated;
