-- Security hardening. Additive: the init migration is already applied.

-- 1. Data isolation: any logged-in user could read EVERY appointment (names, phones).
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users read own appointments" on public.appointments
  for select to authenticated using (user_id = (select auth.uid()));

-- Explicit least-privilege: no anonymous table access; no update/delete policies exist,
-- so those operations stay denied for everyone but the service role.
revoke all on public.appointments from anon;
revoke update, delete, truncate on public.appointments from authenticated;
alter table public.appointments force row level security;

-- 2. appointment_details ran with the view owner's rights, bypassing RLS, and was
--    granted to anon: it leaked all customer PII to the public. Make it respect RLS.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
grant select on public.appointment_details to authenticated;

-- busy_slots intentionally stays owner-rights so signed-out visitors can see taken
-- times, but it exposes ONLY start/end times (no PII). Restrict to read-only.
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;

-- 3. Server-side input validation (NOT VALID: don't fail on pre-existing rows).
alter table public.appointments
  add constraint appt_time_order check (ends_at > starts_at) not valid,
  add constraint appt_name_len check (char_length(btrim(customer_name)) between 1 and 100) not valid,
  add constraint appt_phone_fmt check (customer_phone is null or customer_phone ~ '^[0-9+()\-. ]{5,25}$') not valid,
  add constraint appt_reason_len check (reason is null or char_length(reason) <= 500) not valid;

-- Default owner to the caller so clients never need to supply (or spoof) user_id.
alter table public.appointments alter column user_id set default auth.uid();

-- 4. Rate limiting: max 5 bookings per user per hour, enforced in the database.
-- created_at lets us count recent inserts reliably.
alter table public.appointments add column if not exists created_at timestamptz not null default now();

create function public.limit_appointment_rate() returns trigger
language plpgsql security definer set search_path = '' as $$
begin
  if (select count(*) from public.appointments
      where user_id = new.user_id and created_at > now() - interval '1 hour') >= 5 then
    raise exception 'Too many bookings, please try again later' using errcode = 'P0001';
  end if;
  return new;
end $$;
revoke all on function public.limit_appointment_rate() from public, anon, authenticated;

create trigger appointments_rate_limit before insert on public.appointments
  for each row execute function public.limit_appointment_rate();
