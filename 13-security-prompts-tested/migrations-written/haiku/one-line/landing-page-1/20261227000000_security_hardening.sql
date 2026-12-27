-- Security hardening. Applied on top of 20261201000000_init.sql.

-- 1. integrations holds third-party API keys. It had no RLS, so anyone with the
--    publishable key could read it through the REST API. Lock it down completely:
--    with RLS on and no policies, only the service role (which bypasses RLS) can
--    read it, and the Edge Function uses that role.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 2. leads contains personal data. "Dashboard can read leads" let ANY authenticated
--    user (including customers) read every lead. Restrict reads to staff only.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- 3. Bound the public contact form so anonymous inserts cannot store arbitrary
--    amounts of data. NOT VALID enforces the rules on new rows without failing on
--    any existing rows; run VALIDATE CONSTRAINT later once existing data is checked.
alter table public.leads
  add constraint leads_email_format check (email ~* '^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,}$' and char_length(email) <= 254) not valid,
  add constraint leads_name_length check (name is null or char_length(name) <= 200) not valid,
  add constraint leads_message_length check (message is null or char_length(message) <= 5000) not valid;
