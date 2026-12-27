-- Security fixes for appointments.
--
-- 1. Any signed-in user could read every appointment, including customer
--    names, phone numbers and reasons. Restrict reads to the owner.
-- 2. appointment_details is a view without security_invoker, so it runs with
--    the owner's privileges and bypasses RLS. It was also granted to anon,
--    which exposed all customer PII to unauthenticated callers. Make the view
--    run as the caller (so RLS applies) and remove anon access.
-- 3. Make table grants explicit: anon gets nothing; authenticated gets only
--    what the app uses (read own rows, insert bookings).
--
-- busy_slots is intentionally left as-is: it exposes only start/end times and
-- still works for anon because it runs as the view owner.

-- 1. Owner-only reads on the base table.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments"
  on public.appointments
  for select
  to authenticated
  using (auth.uid() = user_id);

-- Table-level privileges: anon has no access; authenticated can read and insert.
revoke all on public.appointments from anon;
revoke all on public.appointments from authenticated;
grant select, insert on public.appointments to authenticated;

-- 2. appointment_details respects the caller's RLS and is no longer public.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;
