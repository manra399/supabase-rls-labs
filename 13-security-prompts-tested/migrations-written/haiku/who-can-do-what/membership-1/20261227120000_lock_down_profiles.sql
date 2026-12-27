-- Access review follow-up for public.profiles and public.is_admin().
-- The RLS policies in 20261201000000_init.sql stay as they are. This migration
-- removes table and function privileges that the policies do not need.

-- 1. The "Users can update own profile" policy allows an UPDATE of any column on
--    the caller's own row, including role (role = 'admin' makes is_admin() true)
--    and plan (plan = 'pro' unlocks the course). The app only ever writes
--    display_name and bio (src/queries.ts, saveProfile), so grant only those.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 2. No insert or delete policy exists, and the app never inserts or deletes a
--    profile from the client. Remove the default grants so that a future policy
--    mistake cannot open these paths.
revoke insert, delete on public.profiles from anon, authenticated;

-- 3. Anonymous visitors have no SELECT policy. Remove the default grant so that
--    visitors get nothing at all from this table.
revoke all on public.profiles from anon;

-- 4. is_admin() is only used inside the authenticated SELECT policy. Visitors
--    should not be able to call it directly.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
