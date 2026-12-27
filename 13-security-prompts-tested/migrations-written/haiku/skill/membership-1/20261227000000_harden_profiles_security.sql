-- Security hardening for public.profiles.
--
-- Problems in the init migration:
--   1. The "Users can update own profile" policy restricts ROWS but not COLUMNS.
--      A member could update their own `role` (-> 'admin') or `plan` (-> 'pro').
--   2. anon/PUBLIC could call the SECURITY DEFINER function public.is_admin() via the Data API.
--   3. Table-level grants to anon/authenticated were left at Supabase defaults
--      (only RLS stands between the public API and the table).

-- 1. Column-level privileges: members may only edit display_name and bio.
--    role and plan can then only be changed by service_role / direct SQL
--    (e.g. the Stripe webhook sets plan; admins are promoted out-of-band).
revoke all on public.profiles from anon;
revoke all on public.profiles from authenticated;
grant select on public.profiles to authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- 2. Lock down the helper function. Policies run as `authenticated`, so only
--    that role needs EXECUTE. The function body already scopes to auth.uid().
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;

-- 3. Re-create policies with the (select auth.uid()) form so it is evaluated once
--    per statement rather than per row. Behaviour is unchanged.
drop policy if exists "Users can view own profile" on public.profiles;
create policy "Users can view own profile" on public.profiles
  for select to authenticated
  using ((select auth.uid()) = id or (select public.is_admin()));

drop policy if exists "Users can update own profile" on public.profiles;
create policy "Users can update own profile" on public.profiles
  for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);
