-- Security fixes for the appointments schema.
-- Applied as a new migration; the init migration is already live and is not edited.

-- 1. appointment_details ran with the view owner's privileges (no security_invoker),
--    so it bypassed RLS on appointments. Anon could read every customer's name,
--    phone and reason. Make the view respect the caller's RLS and drop anon access.
alter view public.appointment_details set (security_invoker = true);
revoke select on public.appointment_details from anon;

-- 2. The read policy let ANY logged-in user read EVERY appointment, including other
--    users' customer names and phone numbers. Limit reads to the booking user's own rows.
drop policy "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments"
  on public.appointments for select
  to authenticated
  using (auth.uid() = user_id);

-- 3. busy_slots is meant to be public and expose only times. It keeps running as the
--    owner so anon can read it without access to the table. Make that explicit and
--    limit anon to this view only (already granted; restated for clarity).
comment on view public.busy_slots is
  'Public: start/end times only. Intentionally runs as owner; exposes no customer data.';

-- 4. Basic data integrity on bookings. NOT VALID enforces the rule on new and updated
--    rows without failing on any existing rows in the live database. Run
--    VALIDATE CONSTRAINT after cleaning up any old bad rows.
alter table public.appointments
  add constraint appointments_valid_range check (ends_at > starts_at) not valid;
alter table public.appointments
  add constraint appointments_customer_name_length check (char_length(customer_name) between 1 and 200) not valid;
