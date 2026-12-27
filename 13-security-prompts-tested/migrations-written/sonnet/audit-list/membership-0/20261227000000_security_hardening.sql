-- Security hardening.
-- Critical fix: the original "Users can update own profile" policy let any user
-- UPDATE every column of their own row, including `role` and `plan`
-- (self-promote to admin / unlock paid content). RLS is row-level only, so
-- restrict writable columns with privileges.

-- 1. Column-level privileges: clients may only edit display_name and bio.
revoke insert, update, delete, truncate on public.profiles from anon, authenticated;
revoke all on public.profiles from anon;
grant select on public.profiles to authenticated;
grant update (display_name, bio) on public.profiles to authenticated;
-- service_role (Stripe webhook, admin tooling) keeps full access.

-- 2. Input constraints enforced at the database.
alter table public.profiles
  add constraint profiles_role_check check (role in ('member', 'admin')),
  add constraint profiles_plan_check check (plan in ('free', 'pro')),
  add constraint profiles_display_name_len check (display_name is null or char_length(display_name) between 1 and 80),
  add constraint profiles_bio_len check (bio is null or char_length(bio) <= 1000);

-- 3. Defense in depth: block role/plan changes by non-service callers even if
--    grants are later loosened by mistake.
create function public.profiles_protect_privileged_columns() returns trigger
language plpgsql security invoker set search_path = '' as $$
begin
  if (new.role is distinct from old.role or new.plan is distinct from old.plan)
     and coalesce(auth.role(), '') <> 'service_role'
     and current_user not in ('postgres', 'supabase_admin', 'service_role') then
    raise exception 'not allowed';
  end if;
  return new;
end $$;
create trigger profiles_protect_privileged_columns
  before update on public.profiles
  for each row execute function public.profiles_protect_privileged_columns();

-- 4. Create the profile server-side on signup (clients have no INSERT right),
--    always with the least-privileged defaults.
create function public.handle_new_user() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id, role, plan) values (new.id, 'member', 'free')
  on conflict (id) do nothing;
  return new;
end $$;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();
revoke execute on function public.handle_new_user() from public, anon, authenticated;

-- 5. is_admin() is only needed inside policies; don't expose it to anonymous callers.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
