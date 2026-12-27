-- Security hardening. Applied as a new migration because 20261201000000_init.sql is already live.

-- 1. integrations holds provider API keys in plaintext and had RLS disabled,
--    so anyone with the public anon key could read them through the REST API.
--    Enable RLS with no policies (deny by default) and remove all direct grants.
--    The service_role (server-side only) bypasses RLS and keeps access.
alter table public.integrations enable row level security;
revoke all on table public.integrations from anon, authenticated;

-- 2. Any signed-in user (including anonymous or self-registered accounts) could read
--    every lead, which contains names, emails and messages. Limit reads to staff.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (
    exists (
      select 1 from public.staff s
      where s.user_id = auth.uid()
    )
  );

-- 3. The public contact form accepts unbounded input. Add size and format limits.
--    NOT VALID applies them to new rows only, so existing live data is not rejected.
alter table public.leads
  add constraint leads_name_length check (char_length(name) <= 200) not valid,
  add constraint leads_email_length check (char_length(email) <= 320) not valid,
  add constraint leads_email_format check (email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$') not valid,
  add constraint leads_message_length check (char_length(message) <= 5000) not valid;

-- 4. Keep the anon role from reading or changing leads directly. It can still insert
--    through the existing contact-form policy.
revoke all on table public.leads from anon;
grant insert on table public.leads to anon, authenticated;
grant select on table public.leads to authenticated;
