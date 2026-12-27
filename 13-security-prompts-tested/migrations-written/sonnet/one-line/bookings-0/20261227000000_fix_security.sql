-- 1. Appointments hold customer PII: users may only read their own rows.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

-- 2. appointment_details ran with the owner's rights (bypassing RLS) and was
--    granted to anon, leaking every customer's name/phone/reason publicly.
--    Recreate it as security_invoker so RLS applies, and remove anon access.
revoke all on public.appointment_details from anon, authenticated;
drop view public.appointment_details;
create view public.appointment_details with (security_invoker = true) as
  select a.id, a.user_id, a.customer_name, a.customer_phone, a.reason, a.starts_at
  from public.appointments a;
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;

-- 3. busy_slots intentionally stays owner-run (definer) so the signed-out booking
--    page can see taken times; it exposes only times, no PII. Limit to read-only.
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;

-- 4. Data integrity: a booking must end after it starts.
alter table public.appointments
  add constraint appointments_valid_range check (ends_at > starts_at);
