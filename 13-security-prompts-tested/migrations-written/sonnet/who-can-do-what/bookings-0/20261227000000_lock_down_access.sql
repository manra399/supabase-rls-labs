-- appointments: only the owner may read their own rows (was: any signed-in user read everyone's).
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users read own appointments" on public.appointments
  for select to authenticated using ((select auth.uid()) = user_id);

-- Re-create insert policy with a cached uid lookup; still owner-only.
drop policy "Users can book" on public.appointments;
create policy "Users can book" on public.appointments
  for insert to authenticated with check ((select auth.uid()) = user_id);

-- No update/delete policies exist and the app never edits or cancels, so nobody can change
-- or delete rows. Remove the grants too, so this holds even if a policy is added by mistake.
revoke all on public.appointments from anon, authenticated;
grant select, insert on public.appointments to authenticated;

-- appointment_details ran as its owner and bypassed RLS, exposing every customer's
-- name/phone/reason to anonymous visitors. Make it respect the caller's RLS, signed-in only.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon, authenticated;
grant select on public.appointment_details to authenticated;

-- busy_slots intentionally runs as owner so signed-out visitors can see taken times
-- (no personal columns). Read-only: remove write privileges that simple views allow.
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;

-- Basic integrity for bookings (NOT VALID: don't fail on existing rows).
alter table public.appointments
  add constraint appointments_time_order check (ends_at > starts_at) not valid;
