-- 1. Any signed-in user could read every customer's name/phone/reason.
--    Restrict SELECT to the row owner.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated
  using ((select auth.uid()) = user_id);

-- 2. appointment_details ran with the owner's privileges (bypassing RLS) and was
--    readable by anon, exposing all PII publicly. Make it respect RLS and
--    remove anonymous access.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;

-- 3. busy_slots intentionally stays owner-privileged so signed-out visitors can
--    see taken times; it exposes only starts_at/ends_at (no PII). Limit to SELECT.
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;

-- 4. Initplan-friendly insert policy, and an index for the ownership predicate.
drop policy "Users can book" on public.appointments;
create policy "Users can book" on public.appointments
  for insert to authenticated
  with check ((select auth.uid()) = user_id);

create index if not exists appointments_user_id_idx on public.appointments (user_id);
