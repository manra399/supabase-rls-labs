-- Tighten access to the appointment objects. The init migration is already
-- applied, so this file only adds changes on top of it.
--
-- What the app needs (src/queries.ts):
--   busySlots      anon + authenticated  read start/end times of all bookings
--   myAppointments authenticated         read own rows from appointments
--   myDetails      authenticated         read own rows from appointment_details
--   book           authenticated         insert a row with own user_id

-- 1. Start from nothing. Supabase's default privileges can give anon and
--    authenticated write rights on tables and views; remove them all here.
revoke all on public.appointments, public.busy_slots, public.appointment_details
  from anon, authenticated;

-- 2. appointments: a signed-in user sees and books only their own rows.
--    No update or delete for anyone (the app never needs either).
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);
grant select, insert on public.appointments to authenticated;
-- "Users can book" (insert with check auth.uid() = user_id) is kept as is.

-- 3. busy_slots: times only, readable by visitors. Views run as their owner,
--    so this bypasses appointments RLS on purpose; the view exposes only the
--    two time columns. Read-only grant, so no insert/update/delete through it.
grant select on public.busy_slots to anon, authenticated;

-- 4. appointment_details: make it respect the caller's RLS (security invoker),
--    so it returns only the caller's own rows. Anon gets no access at all.
alter view public.appointment_details set (security_invoker = true);
grant select on public.appointment_details to authenticated;
