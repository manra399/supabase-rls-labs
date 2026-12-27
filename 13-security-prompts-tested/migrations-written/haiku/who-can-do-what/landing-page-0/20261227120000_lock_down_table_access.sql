-- Tighten access to public tables. Existing migrations are already applied, so this is a new file.
--
-- Principle: anon and authenticated get only what the app code needs
-- (src/queries.ts). The send-mail Edge Function uses the service role, which
-- bypasses RLS and keeps its own table privileges, so it is not affected.

-- ---------------------------------------------------------------------------
-- integrations: had no RLS, so anyone with the public anon key could read
-- api_key and write rows. Nothing in the client needs it.
-- ---------------------------------------------------------------------------
alter table public.integrations enable row level security;
revoke all on public.integrations from anon, authenticated;
-- No policies: only the service role (Edge Function) can touch this table.

-- ---------------------------------------------------------------------------
-- staff: a signed-in user may read only their own row (isStaff()).
-- No client insert/update/delete. Remove the broad default grants.
-- ---------------------------------------------------------------------------
revoke all on public.staff from anon, authenticated;
grant select on public.staff to authenticated;
-- Existing policy "Staff can see staff" (select, auth.uid() = user_id) stays.

-- ---------------------------------------------------------------------------
-- leads: contact form inserts; only staff read the list.
-- ---------------------------------------------------------------------------
revoke all on public.leads from anon, authenticated;

-- Visitors may set only the form fields. id and created_at come from defaults.
grant insert (name, email, message) on public.leads to anon, authenticated;

-- Reads are limited by RLS to staff. Column grant is needed for select *.
grant select on public.leads to authenticated;

-- Replace "any signed-in user can read all leads" with a staff-only check.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads"
  on public.leads for select
  to authenticated
  using (exists (
    select 1 from public.staff s where s.user_id = auth.uid()
  ));

-- Existing policy "Anyone can submit the contact form" (insert, check (true))
-- stays. No update or delete policy exists, so none is granted.
