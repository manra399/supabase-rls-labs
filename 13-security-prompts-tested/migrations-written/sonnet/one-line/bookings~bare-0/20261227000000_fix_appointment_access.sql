-- 1. Any logged-in user could read every customer's name/phone/reason.
--    Restrict reads to the row owner.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

-- 2. appointment_details ran with the view owner's rights (bypassing RLS) and was
--    readable by anon, exposing all PII publicly. Make it respect the caller's RLS
--    and remove anonymous access.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
revoke all on public.appointment_details from public;
grant select on public.appointment_details to authenticated;

-- 3. busy_slots intentionally runs as owner so users can see taken times across all
--    users, but it exposes only start/end times (no PII). Limit it to logged-in users.
revoke all on public.busy_slots from anon;
revoke all on public.busy_slots from public;
grant select on public.busy_slots to authenticated;

-- 4. Basic data integrity on bookings.
alter table public.appointments
  add constraint appointments_time_order check (ends_at > starts_at);
