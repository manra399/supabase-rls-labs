-- Harden access to appointments.
--
-- Problems fixed here:
--   1. appointments: any signed-in user could read every customer's name, phone and reason.
--   2. appointment_details: a view that runs as its owner (bypassing RLS) with no
--      filter and granted to anon, so every customer's PII was publicly readable.
--   3. anon had table-level privileges on appointments, and authenticated had
--      UPDATE/DELETE/TRUNCATE privileges that no policy used.
--
-- busy_slots is intentionally left as an owner-run view: it exposes only
-- starts_at/ends_at so the public booking page can show which times are taken.

-- 1. Owner-only read on the base table.
drop policy if exists "Logged in users can read appointments" on public.appointments;

create policy "Users can read own appointments"
  on public.appointments
  for select
  to authenticated
  using ((select auth.uid()) = user_id);

-- Keep insert ownership check, using the non-deprecated form.
drop policy if exists "Users can book" on public.appointments;

create policy "Users can book"
  on public.appointments
  for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

-- Least privilege at the grant level too.
revoke all on public.appointments from anon;
revoke all on public.appointments from authenticated;
grant select, insert on public.appointments to authenticated;

-- 2. Run appointment_details as the caller so RLS on appointments applies.
alter view public.appointment_details set (security_invoker = true);

revoke all on public.appointment_details from anon;
revoke all on public.appointment_details from authenticated;
grant select on public.appointment_details to authenticated;
