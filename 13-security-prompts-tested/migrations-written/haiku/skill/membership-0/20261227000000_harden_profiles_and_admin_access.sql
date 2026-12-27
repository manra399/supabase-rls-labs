-- Security hardening for public.profiles and public.is_admin().
--
-- 1. Privilege escalation: the "Users can update own profile" policy lets a user
--    update their own row, but RLS is row-level only. As written, a member could
--    PATCH their own profile with role='admin' (or plan='pro'). Revoke the table-wide
--    UPDATE grant and re-grant it only on the columns users are meant to edit.
--    (The app's saveProfile() only writes display_name and bio.)
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- anon has no business touching this table; RLS would return nothing anyway,
-- but don't rely on that alone.
revoke all on public.profiles from anon;

-- 2. is_admin() is SECURITY DEFINER in the exposed public schema. Postgres grants
--    EXECUTE to PUBLIC by default, so anon could call it over RPC. It only checks
--    auth.uid(), so it isn't leaking data, but it is an unnecessary public endpoint.
--    The RLS policy evaluates it as the authenticated role, so only that role needs EXECUTE.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
