-- The "update own profile" RLS policy lets a user update ANY column of their own row,
-- including role and plan (self-promote to admin, unlock the paid plan for free).
-- RLS cannot restrict columns, so restrict them with column-level privileges.
-- The Stripe webhook uses the service role, which bypasses these grants.
revoke insert, update, delete, truncate on public.profiles from anon, authenticated;
revoke all on public.profiles from anon;
grant update (display_name, bio) on public.profiles to authenticated;

-- is_admin() is only needed inside RLS policies evaluated for signed-in users.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
