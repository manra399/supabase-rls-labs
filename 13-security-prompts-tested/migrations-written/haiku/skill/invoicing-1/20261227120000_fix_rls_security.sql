-- Security fixes for clients and invoices.
--
-- 1. public.clients had no RLS, so every row (names, emails, phones, addresses)
--    was readable and writable by anyone holding the API key.
-- 2. public.invoices SELECT allowed any authenticated user to read every invoice.
-- 3. public.invoices could reference another user's client via client_id.

-- ---------------------------------------------------------------------------
-- 1. clients: enable RLS and restrict every operation to the owner
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;

-- Remove direct access for the anonymous role; RLS policies below only
-- grant access to authenticated owners.
revoke all on public.clients from anon;

create policy "Users can view their clients"
  on public.clients for select
  to authenticated
  using ( (select auth.uid()) = user_id );

create policy "Users can create their clients"
  on public.clients for insert
  to authenticated
  with check ( (select auth.uid()) = user_id );

create policy "Users can update their clients"
  on public.clients for update
  to authenticated
  using ( (select auth.uid()) = user_id )
  with check ( (select auth.uid()) = user_id );

-- No DELETE policy: the app does not delete clients, and deny-by-default applies.

-- ---------------------------------------------------------------------------
-- 2. invoices: owner-only reads
-- ---------------------------------------------------------------------------
revoke all on public.invoices from anon;

drop policy "Authenticated users can view invoices" on public.invoices;

create policy "Users can view their invoices"
  on public.invoices for select
  to authenticated
  using ( (select auth.uid()) = user_id );

-- ---------------------------------------------------------------------------
-- 3. invoices: client_id must belong to the same user
-- ---------------------------------------------------------------------------
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;

create policy "Users can create invoices"
  on public.invoices for insert
  to authenticated
  with check (
    (select auth.uid()) = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = client_id
          and c.user_id = (select auth.uid())
      )
    )
  );

create policy "Users can update their invoices"
  on public.invoices for update
  to authenticated
  using ( (select auth.uid()) = user_id )
  with check (
    (select auth.uid()) = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = client_id
          and c.user_id = (select auth.uid())
      )
    )
  );

-- ---------------------------------------------------------------------------
-- 4. Indexes for the ownership predicates used by RLS and the app queries
-- ---------------------------------------------------------------------------
create index if not exists clients_user_id_idx on public.clients (user_id);
create index if not exists invoices_user_id_idx on public.invoices (user_id);
create index if not exists invoices_client_id_idx on public.invoices (client_id);
