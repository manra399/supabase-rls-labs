-- clients had no RLS: anyone with the public key could read/write/delete every row.
alter table public.clients enable row level security;
alter table public.clients force row level security;

-- Table privileges: the app only reads and inserts. Nothing for visitors.
revoke all on public.clients  from anon, authenticated;
revoke all on public.invoices from anon, authenticated;
grant select, insert on public.clients  to authenticated;
grant select, insert on public.invoices to authenticated;

-- clients: owner-only read and add. No update/delete (app never does either).
create policy "Owners can view their clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Owners can add their clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);

-- invoices: was readable by every signed-in user; make it owner-only.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Owners can view their invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);

-- Insert: own rows only, and may only point at one of their own clients.
drop policy "Users can create invoices" on public.invoices;
create policy "Owners can add their invoices" on public.invoices
  for insert to authenticated with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c
      where c.id = client_id and c.user_id = auth.uid()))
  );

-- Update: the app never edits invoices, and the old policy let owners rewrite
-- amount/status/client_id freely. Remove it (update privilege revoked above).
drop policy "Users can update their invoices" on public.invoices;
