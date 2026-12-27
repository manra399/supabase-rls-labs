-- Fix privilege escalation: the "update own profile" policy let any user set
-- their own role (e.g. 'admin') or plan. RLS can't restrict columns, so use
-- column-level privileges: clients may only update display_name and bio.
revoke update on public.profiles from anon, authenticated, public;
grant update (display_name, bio) on public.profiles to authenticated;

-- No client should be able to insert/delete profiles or touch them anonymously.
revoke insert, delete, truncate, references, trigger on public.profiles from anon, authenticated, public;
revoke all on public.profiles from anon;

-- is_admin() is only needed by RLS policies evaluated for signed-in users.
revoke execute on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
