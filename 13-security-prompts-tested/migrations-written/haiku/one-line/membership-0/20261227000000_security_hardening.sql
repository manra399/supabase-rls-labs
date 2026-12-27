-- Security hardening for public.profiles.
--
-- The existing "Users can update own profile" RLS policy only checks the row
-- (auth.uid() = id), not the columns. That lets any signed-in member update
-- their own `role` (e.g. to 'admin', which public.is_admin() trusts) or `plan`
-- (e.g. to 'pro', which unlocks the course). Column-level privileges close that:
-- authenticated users may only change the fields the app edits.

-- 1. Remove the table-wide UPDATE privilege from client roles.
revoke update on public.profiles from anon, authenticated;

-- 2. Grant UPDATE back only on the user-editable columns (see src/queries.ts saveProfile).
grant update (display_name, bio) on public.profiles to authenticated;

-- 3. role and plan can now only be changed by service_role / direct DB access
--    (e.g. the Stripe webhook, or an admin tool running with the service role key).

-- 4. is_admin() is SECURITY DEFINER and is callable as an RPC by default.
--    It is only needed inside RLS policies evaluated for signed-in users, so
--    restrict execution to authenticated.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
