-- Security hardening for appointments.
--
-- Problems fixed here:
--   1. appointment_details was granted to anon and, as a plain view, ran with
--      its owner's privileges, bypassing RLS. Anyone holding the public API key
--      could read every customer's name, phone and reason.
--   2. The "Logged in users can read appointments" policy let any authenticated
--      user read every customer's PII, not only their own bookings.
--   3. Free-text PII fields had no length limits, and nothing enforced that a
--      booking ends after it starts.

-- ---------------------------------------------------------------------------
-- 1. Customer-details view: respect RLS of the caller and never expose it to anon.
-- ---------------------------------------------------------------------------
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;

-- ---------------------------------------------------------------------------
-- 2. Appointments: each user can read only their own rows.
--    busy_slots stays a view without security_invoker, so it still runs as its
--    owner and exposes only starts_at/ends_at, which is the intended public data.
-- ---------------------------------------------------------------------------
drop policy if exists "Logged in users can read appointments" on public.appointments;

create policy "Users can read own appointments"
  on public.appointments
  for select
  to authenticated
  using (auth.uid() = user_id);

revoke all on public.appointments from anon;
grant select, insert on public.appointments to authenticated;

-- ---------------------------------------------------------------------------
-- 3. Data-integrity and abuse limits. NOT VALID applies them to new and updated
--    rows without failing on existing data; run VALIDATE CONSTRAINT after
--    cleaning up any violating rows.
-- ---------------------------------------------------------------------------
alter table public.appointments
  add constraint appointments_ends_after_start
  check (ends_at > starts_at) not valid;

alter table public.appointments
  add constraint appointments_customer_name_length
  check (char_length(customer_name) between 1 and 200) not valid;

alter table public.appointments
  add constraint appointments_customer_phone_length
  check (customer_phone is null or char_length(customer_phone) <= 30) not valid;

alter table public.appointments
  add constraint appointments_reason_length
  check (reason is null or char_length(reason) <= 2000) not valid;
