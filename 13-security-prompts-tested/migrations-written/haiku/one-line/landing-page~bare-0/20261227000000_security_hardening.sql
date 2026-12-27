-- Security hardening. Written as a new migration because 20261201000000_init.sql is already applied.

-- 1. Leads contain personal data (name, email, message). The old policy let ANY
--    authenticated user read every lead, and anyone can sign up/sign in, so restrict
--    reads to staff only.
drop policy if exists "Dashboard can read leads" on public.leads;

create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));

-- 2. Basic input limits on the public contact form (anon + authenticated can insert).
--    NOT VALID: enforced on all new inserts/updates without failing on existing rows.
alter table public.leads
  add constraint leads_name_length check (char_length(name) <= 200) not valid,
  add constraint leads_email_length check (char_length(email) <= 254) not valid,
  add constraint leads_email_format check (email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$') not valid,
  add constraint leads_message_length check (char_length(message) <= 5000) not valid;

-- 3. integrations stores provider API keys but had NO row level security, so anyone
--    with the public anon key could read and modify them. Lock it down completely:
--    no client role gets access. Server-side code using the service role still can.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;
