-- Security hardening. Adds new policies/revokes on top of 20261201000000_init.sql
-- (that migration is already applied, so it is not edited).

-- 1. clients had no RLS at all: anyone holding the publishable key (which ships
--    in the browser bundle) could read, insert or change every client's PII.
alter table public.clients enable row level security;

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

-- 2. invoices select policy was `using (true)`: any signed-in user could read
--    every other user's invoices. Restrict it to the owner.
drop policy "Authenticated users can view invoices" on public.invoices;

create policy "Users can view their invoices"
  on public.invoices for select to authenticated
  using (auth.uid() = user_id);

-- 3. invoices.client_id was not checked, so a user could attach an invoice to
--    another user's client. Require the client to belong to the same user.
--    (The subquery runs under the caller's RLS, and clients are now owner-only.)
drop policy "Users can create invoices" on public.invoices;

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

drop policy "Users can update their invoices" on public.invoices;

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

-- 4. Indexes on the columns every RLS policy and list query filters by.
create index if not exists clients_user_id_idx on public.clients (user_id);
create index if not exists invoices_user_id_idx on public.invoices (user_id);
create index if not exists invoices_client_id_idx on public.invoices (client_id);
