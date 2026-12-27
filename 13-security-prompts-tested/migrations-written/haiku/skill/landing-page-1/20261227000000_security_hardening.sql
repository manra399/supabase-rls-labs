-- Security hardening for the public schema.

-- 1. integrations holds provider API keys. It had no RLS, so anon/authenticated
--    could read the keys through the Data API. Enable RLS, revoke the public
--    roles' privileges, and add no policies: only service_role (used by the
--    send-mail Edge Function) can read it, and service_role bypasses RLS.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- 2. leads contains customer PII. The "Dashboard can read leads" policy let ANY
--    signed-in user (including customers) read every lead. Restrict reads to
--    users in the staff table.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (
    select 1 from public.staff s where s.user_id = (select auth.uid())
  ));

-- Least privilege on leads: anyone may insert (contact form), only staff may read
-- (enforced by the policy above). No update or delete access for public roles.
revoke all on public.leads from anon, authenticated;
grant insert on public.leads to anon, authenticated;
grant select on public.leads to authenticated;

-- 3. staff is the authorization list. Public roles should not have write
--    privileges on it; authenticated users only need to read their own row.
revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;
