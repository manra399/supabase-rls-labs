-- Users could previously UPDATE any column on their own profile row, including
-- `role` (self-promote to admin) and `plan` (unlock the paid course for free).
-- Restrict client updates to the harmless columns. The service role (Stripe
-- webhook, admin tooling) bypasses these grants and can still set role/plan.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- Profiles are created server-side; clients should not insert/delete rows.
revoke insert, delete on public.profiles from anon, authenticated;

-- No reason for anonymous callers to execute the admin check.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
