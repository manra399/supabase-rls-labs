-- Security fixes for appointments.
-- The earlier init migration is already applied, so these changes live in a new migration.

-- 1. Row access: a signed-in user may only read their own appointments.
--    Previously any authenticated user could read every customer's name, phone and reason.
--    Also replaces the deprecated auth.role() check with the TO clause and (select auth.uid()).
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

-- 2. Table privileges: only the operations the app needs.
--    anon never touches appointments directly. authenticated can read its own rows (policy above)
--    and insert its own rows (existing policy). Update and delete are not offered.
revoke all on public.appointments from anon;
revoke all on public.appointments from authenticated;
grant select, insert on public.appointments to authenticated;

-- 3. appointment_details exposes customer PII. It was owned by the table owner, so it bypassed RLS,
--    and it was granted to anon. Run it as the caller so the RLS policy above applies, and remove anon.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;

-- 4. busy_slots is intentionally public for the signed-out booking page.
--    It returns only starts_at and ends_at, with no user_id or customer data.
--    Keep it as-is, and do not add customer columns to it.
