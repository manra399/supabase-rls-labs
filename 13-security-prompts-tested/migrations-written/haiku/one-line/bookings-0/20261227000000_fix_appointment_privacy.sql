-- Security fixes for appointment data.
--
-- Problems in 20261201000000_init.sql:
--   1. appointment_details was granted to anon and runs with the view owner's
--      privileges, so RLS on appointments was bypassed. Anyone with the public
--      key could read every customer's name, phone and reason for visit.
--   2. The appointments SELECT policy let any signed-in user read every row,
--      not just their own bookings.
--   3. anon had direct table privileges on appointments (via Supabase default
--      grants). Public access should only go through busy_slots.
--   4. Nothing stopped a booking from ending before it starts.

-- 1. Views bypass RLS unless security_invoker is set. Make appointment_details
--    evaluate the caller's RLS, and remove anonymous access to it.
revoke all on public.appointment_details from anon;
alter view public.appointment_details set (security_invoker = true);

-- 2. Users may only read their own appointments.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments"
  on public.appointments
  for select
  to authenticated
  using (auth.uid() = user_id);

-- 3. anon has no business touching the table directly. busy_slots (which is
--    owned by the migration owner and exposes only start/end times) is the
--    public read path and is unaffected by this revoke.
revoke all on public.appointments from anon;

-- 4. Reject bookings that end before they start. NOT VALID so the constraint
--    applies to new rows without failing on any existing data.
alter table public.appointments
  add constraint appointments_end_after_start check (ends_at > starts_at) not valid;
