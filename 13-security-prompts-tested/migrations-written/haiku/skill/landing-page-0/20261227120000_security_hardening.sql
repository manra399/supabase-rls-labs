-- Security hardening. Applies on top of 20261201000000_init.sql.

-- 1. integrations holds third-party API keys in plaintext and had no RLS.
--    Only the send-mail Edge Function (service_role, which bypasses RLS) should read it.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;
-- No policies on purpose: anon/authenticated get no rows and no access at all.

-- 2. leads: any signed-in customer could read every lead (names, emails, messages)
--    because the policy only checked `authenticated`. Limit reads to staff.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (
    exists (
      select 1 from public.staff s
      where s.user_id = (select auth.uid())
    )
  );

-- 3. Table privileges. Supabase grants anon/authenticated ALL privileges on public
--    tables by default, and RLS does not cover TRUNCATE, UPDATE-without-policy, etc.
--    Reset to the minimum each role needs.
revoke all on public.leads from anon, authenticated;
grant insert on public.leads to anon, authenticated;   -- contact form
grant select on public.leads to authenticated;         -- staff dashboard (RLS limits to staff)

revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;         -- RLS limits to own row

-- 4. Staff membership is managed server-side only. No insert/update/delete via the Data API.
--    (Already true via missing policies; the revokes above make it explicit.)
