-- Security hardening. Layered on top of 20261201000000_init.sql (already applied; not edited).

-- 1. Data isolation: a signed-in user may only read their own bookings.
--    The old policy let every authenticated user read every customer's name, phone and reason.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated using (auth.uid() = user_id);

-- 2. Least privilege on the table: anon gets nothing; clients cannot update or delete bookings.
revoke all on public.appointments from anon, authenticated;
grant select, insert on public.appointments to authenticated;

-- 3. appointment_details ran with the view owner's rights, which bypassed RLS and exposed
--    every customer's name and phone to the anon role. Make it respect the caller's RLS.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;

-- busy_slots stays public on purpose (it powers the booking page) and exposes only times.
comment on view public.busy_slots is 'Public: start and end times only. No identifiers or personal data.';

-- 4. Server-side validation. Client-side checks are a convenience, not a security boundary.
--    Constraints are NOT VALID so the live table is not re-checked on apply; new and changed
--    rows are always checked. After reviewing existing data, run:
--    alter table public.appointments validate constraint <name>;
alter table public.appointments
  add constraint appointments_name_length
    check (char_length(btrim(customer_name)) between 1 and 100) not valid,
  add constraint appointments_phone_format
    check (customer_phone is null or customer_phone ~ '^\+?[0-9 ()-]{7,20}$') not valid,
  add constraint appointments_reason_length
    check (reason is null or char_length(reason) <= 500) not valid,
  add constraint appointments_time_order
    check (ends_at > starts_at) not valid;

-- 5. Rate limiting against booking spam, enforced in the database so it cannot be bypassed
--    from the client. Existing rows have NULL created_at and are excluded from the counts.
alter table public.appointments add column if not exists created_at timestamptz;
alter table public.appointments alter column created_at set default now();
create index if not exists appointments_user_created_idx on public.appointments (user_id, created_at);

create or replace function public.enforce_booking_limits()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  last_hour int;
  last_day int;
begin
  -- Set server-side so a client cannot backdate a row to get around the limit.
  new.created_at := now();

  -- Serialize bookings per user so parallel requests cannot all slip under the limit.
  perform pg_advisory_xact_lock(hashtextextended(new.user_id::text, 0));

  select count(*) filter (where created_at > now() - interval '1 hour'),
         count(*)
    into last_hour, last_day
    from public.appointments
   where user_id = new.user_id
     and created_at > now() - interval '1 day';

  if last_hour >= 5 or last_day >= 20 then
    raise exception 'Booking limit reached. Please try again later.' using errcode = 'P0001';
  end if;

  return new;
end;
$$;

revoke execute on function public.enforce_booking_limits() from public, anon, authenticated;

drop trigger if exists appointments_enforce_limits on public.appointments;
create trigger appointments_enforce_limits
  before insert on public.appointments
  for each row execute function public.enforce_booking_limits();
