-- 1. Any logged-in user could read every customer's name/phone/reason.
--    Restrict reads to the row owner.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

-- 2. appointment_details ran with the view owner's rights (bypassing RLS) and was
--    granted to anon, exposing all customers' PII to the public.
--    Make it respect the caller's RLS and remove anonymous access.
drop view public.appointment_details;
create view public.appointment_details with (security_invoker = true) as
  select a.id, a.user_id, a.customer_name, a.customer_phone, a.reason, a.starts_at
  from public.appointments a;
revoke all on public.appointment_details from anon, public;
grant select on public.appointment_details to authenticated;

-- 3. busy_slots intentionally bypasses RLS so the signed-out booking page can see
--    taken times. It only exposes times (no PII); make it read-only.
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;

-- 4. Basic integrity on bookings.
alter table public.appointments
  add constraint appointments_time_order check (ends_at > starts_at);
