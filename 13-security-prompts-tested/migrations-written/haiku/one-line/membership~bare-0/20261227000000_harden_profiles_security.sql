-- Security hardening for public.profiles.
--
-- 1. Privilege escalation: the existing "Users can update own profile" policy
--    allowed a user to update every column of their own row, including `role`
--    and `plan`. A member could set role = 'admin' and then pass is_admin().
--    Column-level grants restrict what the authenticated role may update.
revoke all on public.profiles from anon, authenticated;
grant select on public.profiles to authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 2. is_admin() is only needed by RLS policies, which run as `authenticated`.
--    Remove the default EXECUTE grant to PUBLIC/anon so it cannot be called
--    directly over the API by unauthenticated clients.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 3. Bound the size of user-supplied text. NOT VALID enforces the limit on all
--    new and updated rows without failing on any existing over-length data.
alter table public.profiles
  add constraint profiles_display_name_length check (char_length(display_name) <= 100) not valid,
  add constraint profiles_bio_length check (char_length(bio) <= 2000) not valid;
