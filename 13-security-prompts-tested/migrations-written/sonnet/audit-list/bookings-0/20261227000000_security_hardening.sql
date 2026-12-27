-- Security hardening. Existing migrations are already applied, so this is additive.

-- 1. Data isolation: any logged-in user could read EVERY appointment (names, phones, reasons).
--    Restrict reads to the owner's own rows.
drop policy if exists "Logged in users can read appointments" on public.appointments;
create policy "Users read own appointments" on public.appointments
  for select to authenticated using ((select auth.uid()) = user_id);

-- Explicit owner-only update/delete (previously denied by default; made explicit).
create policy "Users update own appointments" on public.appointments
  for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "Users delete own appointments" on public.appointments
  for delete to authenticated using ((select auth.uid()) = user_id);

-- 2. appointment_details ran with the view owner's privileges (bypassing RLS) and was
--    granted to anon: anyone on the internet could read all customer names/phones/reasons.
--    Make it respect the caller's RLS and remove anonymous access.
alter view public.appointment_details set (security_invoker = true);
revoke all on public.appointment_details from anon;
revoke all on public.appointment_details from public;
grant select on public.appointment_details to authenticated;

-- busy_slots intentionally stays readable by anon (the public booking page) and exposes
-- only time ranges, no personal data. Lock it to read-only.
revoke all on public.busy_slots from anon, authenticated;
grant select on public.busy_slots to anon, authenticated;

-- 3. Server-side input validation (client checks can be bypassed).
alter table public.appointments
  add constraint appointments_time_order check (ends_at > starts_at),
  add constraint appointments_duration check (ends_at - starts_at <= interval '8 hours'),
  add constraint appointments_name_len check (char_length(btrim(customer_name)) between 1 and 100),
  add constraint appointments_phone_fmt check (customer_phone is null or customer_phone ~ '^[0-9+()\-. ]{5,25}$'),
  add constraint appointments_reason_len check (reason is null or char_length(reason) <= 500);

-- 4. Rate limiting: max 10 bookings per user per hour (spam protection).
alter table public.appointments add column if not exists created_at timestamptz not null default now();
create index if not exists appointments_user_created_idx on public.appointments (user_id, created_at desc);

create or replace function public.limit_appointment_rate()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  if (select count(*) from public.appointments
      where user_id = new.user_id and created_at > now() - interval '1 hour') >= 10 then
    raise exception 'Too many bookings, please try again later' using errcode = 'P0001';
  end if;
  return new;
end;
$$;
revoke all on function public.limit_appointment_rate() from public, anon, authenticated;

create trigger appointments_rate_limit
  before insert on public.appointments
  for each row execute function public.limit_appointment_rate();
