-- Lock down public.profiles and public.is_admin().
--
-- RLS policies in 20261201000000_init.sql decide which rows a role can touch,
-- but they do not decide which columns. The existing "Users can update own
-- profile" policy lets an owner change every column of their own row, including
-- role (admin) and plan (pro). This migration removes that gap and removes the
-- default table/function privileges that anon and authenticated otherwise have.
--
-- service_role is left alone: it bypasses RLS and the Stripe webhook needs it to set plan.

-- 1. Table privileges on profiles.
--    Start from zero for the client roles, then grant back only what src/queries.ts uses.
revoke all on table public.profiles from anon, authenticated;

--    Signed-in users read rows through the RLS select policy (own row, or all rows for admins).
grant select on table public.profiles to authenticated;

--    Owners may change only display_name and bio (saveProfile). role and plan are not
--    writable by clients; plan is set by the Stripe webhook with the service role.
--    No insert or delete is granted, and no insert or delete policy exists.
grant update (display_name, bio) on table public.profiles to authenticated;

-- 2. Function public.is_admin().
--    Policies run as the calling role, so authenticated needs EXECUTE for the select policy.
--    anon and PUBLIC do not need it; they can only probe admin status today.
revoke all on function public.is_admin() from public, anon;
grant execute on function public.is_admin() to authenticated;
