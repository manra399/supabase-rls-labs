-- Security fixes for row-level security. The init migration is already applied,
-- so these changes live in a new migration.

-- 1. clients: RLS was never enabled, so anyone holding the public anon key could
--    read, change or delete every client record (names, emails, phones, addresses).
alter table public.clients enable row level security;
revoke all on public.clients from anon;

create policy "Users can view their clients"
  on public.clients for select to authenticated
  using (auth.uid() = user_id);

create policy "Users can create their clients"
  on public.clients for insert to authenticated
  with check (auth.uid() = user_id);

create policy "Users can update their clients"
  on public.clients for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id);

create policy "Users can delete their clients"
  on public.clients for delete to authenticated
  using (auth.uid() = user_id);

-- 2. invoices: the SELECT policy let any signed-in user read every user's invoices.
drop policy "Authenticated users can view invoices" on public.invoices;

create policy "Users can view their invoices"
  on public.invoices for select to authenticated
  using (auth.uid() = user_id);

-- 3. invoices: nothing stopped a user from attaching an invoice to another user's
--    client (client_id). Require that any referenced client belongs to the caller.
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;

create policy "Users can create their invoices"
  on public.invoices for insert to authenticated
  with check (
    auth.uid() = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = client_id and c.user_id = auth.uid()
      )
    )
  );

create policy "Users can update their invoices"
  on public.invoices for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = client_id and c.user_id = auth.uid()
      )
    )
  );

-- Defense in depth: the anon role should have no direct access to either table.
revoke all on public.invoices from anon;
