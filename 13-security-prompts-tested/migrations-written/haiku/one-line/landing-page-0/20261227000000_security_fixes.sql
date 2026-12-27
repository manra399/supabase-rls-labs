-- Security fixes on top of 20261201000000_init.sql (already applied; not edited).

-- 1. integrations holds provider API keys. It had no RLS, so anon and
--    authenticated clients could read it through the REST API. Enable RLS with
--    no policies (nothing is allowed for client roles) and revoke the table
--    grants. The send-mail Edge Function uses the service role, which bypasses RLS.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 2. Leads are personal data. The old policy let ANY authenticated user (including
--    customers) read every lead. Restrict reads to rows of staff members.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- 3. Limit abuse of the public contact form. NOT VALID enforces the rules on new
--    inserts without failing on any existing rows.
alter table public.leads
  add constraint leads_email_format check (email ~* '^[^@\s]{1,64}@[^@\s]+\.[^@\s]{2,}$' and char_length(email) <= 320) not valid,
  add constraint leads_name_length check (char_length(name) <= 200) not valid,
  add constraint leads_message_length check (char_length(message) <= 5000) not valid;
