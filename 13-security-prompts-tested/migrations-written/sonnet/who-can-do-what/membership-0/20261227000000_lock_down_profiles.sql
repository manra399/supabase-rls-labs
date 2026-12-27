-- Owners could previously update every column of their own row, including
-- role (self-promote to admin) and plan (unlock the paid course for free).
-- Restrict privileges at the column level; RLS policies stay as they are.

revoke all on table public.profiles from anon, authenticated, public;

-- Reads are still filtered by the existing RLS select policy (own row, or admin).
grant select on table public.profiles to authenticated;

-- The app's Settings page only changes these two columns.
grant update (display_name, bio) on table public.profiles to authenticated;

-- No insert/delete from clients: the app never does either, and no policy allows it.
-- (service_role, used by the Stripe webhook, bypasses RLS and keeps its grants.)

-- is_admin() is only needed by the RLS policy for signed-in users.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
