-- Tighten access to staff, leads and integrations.
-- Table-level grants are removed first so that only the privileges listed
-- below exist, then RLS policies narrow them further.

-- integrations: holds API keys. Nothing signed-in or anonymous may touch it.
-- The send-mail Edge Function uses the service role key, which bypasses RLS
-- and keeps its own privileges.
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;

-- staff: a signed-in user may read only their own row. Nobody may write it
-- through the API; rows are added by an administrator outside the API.
revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;
-- policy "Staff can see staff" (from init) stays: auth.uid() = user_id

-- leads: anyone may submit the contact form, but only staff may read leads.
revoke all on public.leads from anon, authenticated;
-- Insert only the fields the form sends. id and created_at keep their defaults,
-- so a visitor cannot backdate or choose them.
grant insert (name, email, message) on public.leads to anon, authenticated;
grant select on public.leads to authenticated;

drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads
  for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = auth.uid()));
-- policy "Anyone can submit the contact form" (from init) stays
