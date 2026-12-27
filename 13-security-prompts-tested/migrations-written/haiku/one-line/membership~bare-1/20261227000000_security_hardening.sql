-- Security hardening for public.profiles and related helpers.
-- Applied as a new migration; earlier migrations are left untouched.

-- 1. Stop members from escalating privileges through the own-row UPDATE policy.
--    RLS limits WHICH rows a user can update, not WHICH columns. Column-level
--    grants limit the columns: members may only edit their display name and bio.
--    `role` and `plan` can then only be changed by a privileged role (service_role
--    / dashboard / migrations), which bypasses these grants.
revoke all on public.profiles from anon;
revoke insert, update, delete, truncate, references, trigger on public.profiles from authenticated;
grant select on public.profiles to authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 2. is_admin() is only needed inside RLS policies evaluated as "authenticated".
--    Do not let anonymous callers or PUBLIC invoke it via the REST RPC endpoint.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 3. Bound user-supplied text at the database layer.
--    NOT VALID avoids failing on existing rows; new and updated rows are checked.
alter table public.profiles
  add constraint profiles_display_name_length check (char_length(display_name) <= 100) not valid,
  add constraint profiles_bio_length check (char_length(bio) <= 2000) not valid;
