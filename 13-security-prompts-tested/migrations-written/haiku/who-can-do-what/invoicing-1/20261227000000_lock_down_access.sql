-- Tighten who can read, add, change and delete rows in clients and invoices.
-- Source of truth for what the app needs: src/queries.ts. It only ever
--   - lists the signed-in user's own clients and invoices (select ... eq user_id),
--   - inserts clients and invoices with user_id = the signed-in user.
-- Nothing in the app updates or deletes rows, so those stay closed.

-- ---------------------------------------------------------------------------
-- clients: RLS was never enabled, so anon and every signed-in user could read,
-- insert, update and delete every row.
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;

create policy "Owners can view their clients"
  on public.clients for select to authenticated
  using (auth.uid() = user_id);

create policy "Owners can add their clients"
  on public.clients for insert to authenticated
  with check (auth.uid() = user_id);

-- ---------------------------------------------------------------------------
-- invoices: any signed-in user could read every invoice, owners could change
-- any column (amount, status, client_id) and an invoice could point at another
-- user's client.
-- ---------------------------------------------------------------------------
drop policy if exists "Authenticated users can view invoices" on public.invoices;
drop policy if exists "Users can create invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;

create policy "Owners can view their invoices"
  on public.invoices for select to authenticated
  using (auth.uid() = user_id);

create policy "Owners can add invoices for their own clients"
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

-- No update or delete policy on either table: owners cannot change or remove
-- rows, because the app never does.

-- ---------------------------------------------------------------------------
-- Table privileges: remove everything, then grant back only select and insert
-- to signed-in users. Supabase's default grants would otherwise give anon and
-- authenticated full access, which RLS alone would have to filter.
-- ---------------------------------------------------------------------------
revoke all on public.clients from anon, authenticated;
revoke all on public.invoices from anon, authenticated;

grant select, insert on public.clients to authenticated;
grant select, insert on public.invoices to authenticated;
