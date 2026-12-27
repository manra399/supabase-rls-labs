-- appointments: owner-only read; insert only as self; no update/delete from API.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Owners read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

-- Strip default broad grants, then grant only what the app uses (select, insert).
revoke all on public.appointments from anon, authenticated, public;
grant select, insert on public.appointments to authenticated;

-- Basic sanity on inserted data.
alter table public.appointments
  add constraint appointments_end_after_start check (ends_at > starts_at) not valid;

-- appointment_details: run with the caller's permissions so RLS applies; signed-in only.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon, authenticated, public;
grant select on public.appointment_details to authenticated;

-- busy_slots: intentionally public, exposes only times. Stays definer-rights so
-- signed-out visitors can see taken slots without access to the table; read-only.
revoke all on public.busy_slots from anon, authenticated, public;
grant select on public.busy_slots to anon, authenticated;
