-- Privilege escalation fix: the "update own profile" policy let any user set
-- their own role (e.g. 'admin') or plan. RLS can't restrict columns, so use
-- column-level privileges: users may only edit display_name and bio.
revoke update on public.profiles from anon, authenticated;
grant update (display_name, bio) on public.profiles to authenticated;

-- Anonymous visitors have no business touching profiles at all.
revoke all on public.profiles from anon;

-- Only signed-in users need to call is_admin() (used inside RLS policies).
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
