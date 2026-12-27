-- 1. Appointments held customer PII readable by every logged-in user. Restrict to owner.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

-- 2. appointment_details ran with the view owner's rights (bypassing RLS) and was
--    granted to anon: anyone could dump names/phones/reasons. Make it respect RLS
--    and remove anonymous access.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
revoke all on public.appointment_details from authenticated;
grant select on public.appointment_details to authenticated;

-- 3. busy_slots intentionally exposes only time ranges (no PII) across all users,
--    so it stays owner-rights, but is limited to signed-in users.
revoke all on public.busy_slots from anon;
revoke all on public.busy_slots from authenticated;
grant select on public.busy_slots to authenticated;

-- 4. Data integrity.
alter table public.appointments
  add constraint appointments_time_order check (ends_at > starts_at);
