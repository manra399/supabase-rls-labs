-- Users could update their own `role` and `plan` (the UPDATE policy only checks row
-- ownership), allowing self-promotion to admin and a free paywall bypass.
-- Restrict client-writable columns; role/plan can only be changed by service_role/postgres.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- Defense in depth: anon has no business touching profiles at all.
revoke all on public.profiles from anon;

-- is_admin() is SECURITY DEFINER in an exposed schema; EXECUTE defaults to PUBLIC.
-- Only authenticated needs it (it is used by the profiles SELECT policy).
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
