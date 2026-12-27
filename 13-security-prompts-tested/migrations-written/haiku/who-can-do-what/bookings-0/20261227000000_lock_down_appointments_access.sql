-- Tighten access to appointments and its views.
-- App needs (see src/queries.ts):
--   busySlots()    signed out: starts_at/ends_at of every booking
--   myAppointments() signed in: the caller's own rows from appointments
--   myDetails()    signed in: the caller's own rows from appointment_details
--   book()         signed in: insert a row for the caller only

-- 1. Table: owners only. Signed-in users may read only rows they own,
--    and may insert only rows they own. No update or delete is needed.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments"
  on public.appointments for select
  to authenticated
  using (auth.uid() = user_id);

-- Insert policy "Users can book" (to authenticated, check auth.uid() = user_id) is kept as is.

-- Remove any table privileges Supabase's default grants gave anon/authenticated
-- (RLS would block them anyway; this is defence in depth), then grant back only what is used.
revoke all on public.appointments from public, anon, authenticated;
grant select, insert on public.appointments to authenticated;

-- 2. appointment_details: it exposed names and phones of every booking to anon.
--    Run it as the caller so the table's RLS applies: each user sees only their own rows.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from public, anon, authenticated;
grant select on public.appointment_details to authenticated;

-- 3. busy_slots: deliberately readable by anon, but only the two time columns.
--    It stays a normal (owner-run) view so anon can see the times without seeing the rows.
revoke all on public.busy_slots from public, anon, authenticated;
grant select on public.busy_slots to anon, authenticated;
