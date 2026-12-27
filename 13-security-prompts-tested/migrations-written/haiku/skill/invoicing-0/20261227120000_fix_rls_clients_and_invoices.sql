-- Security fixes for public.clients and public.invoices.
--
-- 1. public.clients had no RLS at all. Any holder of the publishable/anon key
--    could read, modify or delete every client's name, email, phone and address.
-- 2. invoices_select used `using (true)` for `authenticated`, so any signed-in
--    user could read every other user's invoices (BOLA / IDOR).
-- 3. invoices insert/update only checked user_id, so an invoice could reference
--    another user's client via client_id.

-- ---------------------------------------------------------------------------
-- clients
-- ---------------------------------------------------------------------------
alter table public.clients enable row level security;

-- anon should never touch these tables; authenticated access is governed by RLS.
revoke all on public.clients from anon;
revoke all on public.invoices from anon;

grant select, insert, update on public.clients to authenticated;

create policy "Users can view their own clients"
  on public.clients for select
  to authenticated
  using ((select auth.uid()) = user_id);

create policy "Users can create their own clients"
  on public.clients for insert
  to authenticated
  with check ((select auth.uid()) = user_id);

create policy "Users can update their own clients"
  on public.clients for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- ---------------------------------------------------------------------------
-- invoices
-- ---------------------------------------------------------------------------
grant select, insert, update on public.invoices to authenticated;

drop policy if exists "Authenticated users can view invoices" on public.invoices;
drop policy if exists "Users can create invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;

create policy "Users can view their own invoices"
  on public.invoices for select
  to authenticated
  using ((select auth.uid()) = user_id);

-- A client_id, when set, must point to one of the caller's own clients.
create policy "Users can create their own invoices"
  on public.invoices for insert
  to authenticated
  with check (
    (select auth.uid()) = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = invoices.client_id
          and c.user_id = (select auth.uid())
      )
    )
  );

create policy "Users can update their own invoices"
  on public.invoices for update
  to authenticated
  using ((select auth.uid()) = user_id)
  with check (
    (select auth.uid()) = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = invoices.client_id
          and c.user_id = (select auth.uid())
      )
    )
  );

-- ---------------------------------------------------------------------------
-- indexes for the user_id predicates used by RLS and the dashboard queries
-- ---------------------------------------------------------------------------
create index if not exists clients_user_id_idx on public.clients (user_id);
create index if not exists invoices_user_id_idx on public.invoices (user_id);
create index if not exists invoices_client_id_idx on public.invoices (client_id);
