-- Users could update their own row, including role and plan (self-promotion to
-- admin, free paywall bypass). Restrict updates to safe columns via column grants.
-- The service role (Stripe webhook) is unaffected.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- No access for anonymous users at all.
revoke all on public.profiles from anon;

-- Recreate policies with (select auth.uid()) for per-statement caching.
drop policy "Users can view own profile" on public.profiles;
drop policy "Users can update own profile" on public.profiles;

create policy "Users can view own profile" on public.profiles for select to authenticated
  using ((select auth.uid()) = id or (select public.is_admin()));

create policy "Users can update own profile" on public.profiles for update to authenticated
  using ((select auth.uid()) = id)
  with check ((select auth.uid()) = id);

-- SECURITY DEFINER helper: not callable by anon / PUBLIC.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
