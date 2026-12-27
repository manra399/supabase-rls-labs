-- 1. integrations holds API keys and had no RLS: it was readable/writable by anyone with the public key.
alter table public.integrations enable row level security;
alter table public.integrations force row level security;
revoke all on public.integrations from anon, authenticated;
-- No policies: only the service role (which bypasses RLS) can access it.

-- 2. Leads (personal data) were readable by every signed-in user. Restrict to staff.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

-- 3. Public contact form insert: keep it open, but limit it to the intended columns and sane input.
drop policy if exists "Anyone can submit the contact form" on public.leads;
create policy "Anyone can submit the contact form" on public.leads for insert to anon, authenticated
  with check (
    email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$'
    and length(email) <= 320
    and length(coalesce(name, '')) <= 200
    and length(coalesce(message, '')) <= 5000
  );
revoke all on public.leads from anon, authenticated;
grant insert (name, email, message) on public.leads to anon, authenticated;
grant select on public.leads to authenticated;

-- 4. staff: read-only for users, no client writes.
revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;
