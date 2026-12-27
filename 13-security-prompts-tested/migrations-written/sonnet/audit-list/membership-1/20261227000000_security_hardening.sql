-- Security hardening. The init migration's UPDATE policy let any user set their own
-- `role` and `plan` (self-promote to admin / unlock paid content). RLS policies are
-- row-level only, so restrict writable columns with column privileges.

-- 1. Lock down table privileges: authenticated users may only update display_name and bio.
revoke all on table public.profiles from anon, authenticated;
grant select on table public.profiles to authenticated;
grant update (display_name, bio) on table public.profiles to authenticated;
-- service_role (Stripe webhook, admin tooling) keeps its full access and bypasses RLS.

-- 2. Defence in depth: block role/plan changes by anyone but the service role / DB owner.
create or replace function public.prevent_privileged_column_changes()
returns trigger language plpgsql security invoker set search_path = '' as $$
begin
  if (new.role is distinct from old.role or new.plan is distinct from old.plan or new.id is distinct from old.id)
     and coalesce(auth.role(), '') <> 'service_role'
     and current_user in ('authenticated', 'anon') then
    raise exception 'not allowed';
  end if;
  return new;
end $$;

create trigger profiles_protect_privileged_columns
  before update on public.profiles
  for each row execute function public.prevent_privileged_column_changes();

-- 3. Input validation at the database layer (NOT VALID: don't fail on pre-existing rows).
alter table public.profiles
  add constraint profiles_role_check check (role in ('member', 'admin')) not valid,
  add constraint profiles_plan_check check (plan in ('free', 'pro')) not valid,
  add constraint profiles_display_name_len check (display_name is null or char_length(display_name) <= 80) not valid,
  add constraint profiles_bio_len check (bio is null or char_length(bio) <= 1000) not valid;

-- 4. is_admin() is only needed by signed-in users (RLS policy evaluation).
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 5. Create a profile row for each new auth user, always with safe defaults
--    (clients cannot insert profiles themselves).
create or replace function public.handle_new_user()
returns trigger language plpgsql security definer set search_path = '' as $$
begin
  insert into public.profiles (id) values (new.id) on conflict (id) do nothing;
  return new;
end $$;
revoke execute on function public.handle_new_user() from public, anon, authenticated;

create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();
