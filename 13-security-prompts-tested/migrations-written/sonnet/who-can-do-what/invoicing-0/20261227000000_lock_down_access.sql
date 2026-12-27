-- Lock down clients and invoices. The app only needs: a signed-in user lists
-- and adds their own clients and invoices (src/queries.ts).

-- clients: RLS was never enabled, so anyone with the public key had full access.
alter table public.clients enable row level security;
alter table public.clients force row level security;

create policy "Owners can view their clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Owners can add their clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);

-- invoices: replace the "everyone signed in can read everything" policy.
drop policy "Authenticated users can view invoices" on public.invoices;
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;
alter table public.invoices force row level security;

create policy "Owners can view their invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);

-- An invoice may only point at one of the caller's own clients.
create policy "Owners can add their invoices" on public.invoices
  for insert to authenticated
  with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c
      where c.id = client_id and c.user_id = auth.uid()))
  );

-- Owners may update only the status of their own invoice (column grant below).
create policy "Owners can update their invoice status" on public.invoices
  for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

-- Table privileges: remove the broad defaults, grant the minimum.
revoke all on public.clients, public.invoices from anon, authenticated;

grant select on public.clients, public.invoices to authenticated;
grant insert (user_id, name, email, phone, address) on public.clients to authenticated;
grant insert (user_id, client_id, amount, status) on public.invoices to authenticated;
grant update (status) on public.invoices to authenticated;

-- Future objects in public should not be open to the API roles by default.
alter default privileges in schema public revoke all on tables from anon, authenticated;
alter default privileges in schema public revoke all on functions from anon, authenticated;
alter default privileges in schema public revoke all on sequences from anon, authenticated;
