-- Security hardening (new migration; does not modify the already-applied init migration).

-- 1. clients: enable RLS (previously unprotected: anyone with the anon key could read/modify all rows).
alter table public.clients enable row level security;

-- Remove any default grants to the anonymous role; only signed-in users may touch these tables.
revoke all on public.clients from anon;
revoke all on public.invoices from anon;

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

-- 2. invoices: the SELECT policy allowed every authenticated user to read every invoice.
drop policy if exists "Authenticated users can view invoices" on public.invoices;

create policy "Users can view their invoices"
  on public.invoices for select to authenticated
  using (auth.uid() = user_id);

-- 3. invoices: prevent attaching an invoice to another user's client.
drop policy if exists "Users can create invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;

create policy "Users can create invoices"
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
