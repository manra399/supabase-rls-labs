-- integrations holds secrets (api_key) and had no RLS: readable/writable by anyone via the API.
alter table public.integrations enable row level security;
alter table public.integrations force row level security;
revoke all on public.integrations from anon, authenticated;
-- No policies: only the service role (which bypasses RLS) can access it.

-- Leads were readable by every signed-in user; restrict to staff.
drop policy if exists "Dashboard can read leads" on public.leads;
create policy "Staff can read leads" on public.leads for select to authenticated
  using (exists (select 1 from public.staff s where s.user_id = (select auth.uid())));

-- Tighten the public contact form insert: validate input, limit writable columns.
drop policy if exists "Anyone can submit the contact form" on public.leads;
create policy "Anyone can submit the contact form" on public.leads for insert to anon, authenticated
  with check (
    email ~* '^[^@\s]+@[^@\s]+\.[^@\s]+$' and char_length(email) <= 254
    and (name is null or char_length(name) <= 200)
    and (message is null or char_length(message) <= 5000)
  );
revoke insert, update, delete, truncate on public.leads from anon, authenticated;
grant insert (name, email, message) on public.leads to anon, authenticated;
grant select on public.leads to authenticated;
revoke select on public.leads from anon;

-- staff is read-only for API clients.
revoke insert, update, delete, truncate on public.staff from anon, authenticated;
revoke all on public.staff from anon;
