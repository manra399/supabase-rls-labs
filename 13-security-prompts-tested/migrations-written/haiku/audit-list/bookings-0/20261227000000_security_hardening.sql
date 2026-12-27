-- Security hardening. Runs after 20261201000000_init.sql (already applied to the live database).

-- 1. Data isolation: a signed-in user may only read their own bookings.
--    The old policy let any authenticated user read every customer's name, phone and reason.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users can read own appointments" on public.appointments
  for select to authenticated
  using ((select auth.uid()) = user_id);

-- 2. Least privilege at the table level. RLS is the primary gate; anon gets no table privileges at all.
revoke all on public.appointments from anon, authenticated;
grant select, insert on public.appointments to authenticated;

-- 3. Views run as their owner and bypass RLS unless told otherwise.
--    appointment_details exposes customer PII: make it respect the caller's RLS and keep it away from anon.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon, authenticated;
grant select on public.appointment_details to authenticated;
-- busy_slots intentionally stays owner-privileged: it exposes only starts_at/ends_at for the public booking page.

-- 4. Support for rate limiting: when each booking was created.
alter table public.appointments
  add column if not exists created_at timestamptz not null default now();
create index if not exists appointments_user_created_idx
  on public.appointments (user_id, created_at);

-- 5. Input constraints. NOT VALID means they are enforced on new rows only, so this migration
--    cannot fail on legacy data. Run ALTER TABLE ... VALIDATE CONSTRAINT after cleaning old rows.
alter table public.appointments
  add constraint appointments_name_length
    check (char_length(btrim(customer_name)) between 1 and 100) not valid,
  add constraint appointments_phone_format
    check (customer_phone is null or customer_phone ~ '^\+?[0-9 ()-]{6,30}$') not valid,
  add constraint appointments_reason_length
    check (reason is null or char_length(reason) <= 500) not valid,
  add constraint appointments_duration
    check (ends_at > starts_at and ends_at <= starts_at + interval '4 hours') not valid;

-- 6. Booking rules enforced in the database, so they hold no matter which client sends the request.
--    - No bookings in the past.
--    - At most 5 bookings per user per hour (spam control for signed-in accounts).
--    SQLSTATEs 22023 and 54000 are the only ones the client shows verbatim; see src/errors.ts.
create or replace function public.enforce_booking_rules()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
declare
  recent_count integer;
begin
  if new.starts_at < now() then
    raise exception 'Please choose a time in the future.' using errcode = '22023';
  end if;

  select count(*) into recent_count
    from public.appointments
   where user_id = new.user_id
     and created_at > now() - interval '1 hour';

  if recent_count >= 5 then
    raise exception 'Too many bookings in a short time. Please try again later.' using errcode = '54000';
  end if;

  return new;
end;
$$;

revoke all on function public.enforce_booking_rules() from public, anon, authenticated;

drop trigger if exists appointments_enforce_booking_rules on public.appointments;
create trigger appointments_enforce_booking_rules
  before insert on public.appointments
  for each row execute function public.enforce_booking_rules();
