-- Security hardening for public.profiles.
--
-- The existing "Users can update own profile" policy checks row ownership only.
-- Without column restrictions, any authenticated member could run
--   update profiles set role = 'admin', plan = 'pro' where id = auth.uid();
-- which grants admin access and bypasses the paywall.
--
-- Fix: remove table-wide UPDATE from the client roles and grant UPDATE only on
-- the columns users are meant to edit. role and plan can then only be changed
-- by the service role (e.g. the Stripe webhook) or a migration.

revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- is_admin() is only used inside RLS policies for authenticated users, so
-- anonymous callers have no reason to execute it.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
