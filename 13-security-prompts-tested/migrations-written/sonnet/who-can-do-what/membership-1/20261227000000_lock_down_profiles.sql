-- Owners could previously update every column of their own row (role, plan, id),
-- letting any user make themselves admin or 'pro'. Restrict to the columns the
-- Settings page writes. role/plan are only changed by the service role (Stripe webhook).

-- Reset privileges: Supabase grants broad table rights to anon/authenticated by default.
revoke all on table public.profiles from anon, authenticated;

-- Signed-in users: read (RLS limits to own row, or all rows for admins) ...
grant select on table public.profiles to authenticated;
-- ... and change only their own display_name and bio (RLS limits to own row).
grant update (display_name, bio) on table public.profiles to authenticated;

-- is_admin() is only needed by the authenticated-role policy; anon has no use for it.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
