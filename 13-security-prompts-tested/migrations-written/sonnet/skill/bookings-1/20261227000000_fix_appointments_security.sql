-- 1. Any signed-in user could read every customer's name/phone/reason.
--    Restrict reads to the row owner. (auth.role() is also deprecated.)
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated
  using ((select auth.uid()) = user_id);

-- Re-create the insert policy with the initplan-friendly form.
drop policy if exists "Users can book" on public.appointments;
create policy "Users can book" on public.appointments
  for insert to authenticated
  with check ((select auth.uid()) = user_id);

-- 2. appointment_details was a definer-rights view granted to anon: it bypassed
--    RLS and exposed all customer PII to the public. Make it respect RLS and
--    remove anonymous access.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;

-- 3. busy_slots intentionally bypasses RLS so signed-out visitors can see which
--    times are taken. It exposes only starts_at/ends_at (no PII); read-only.
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;

-- 4. Anonymous users have no business touching the base table directly.
revoke all on public.appointments from anon;
