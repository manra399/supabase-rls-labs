-- Tighten access to clients and invoices.
--
-- What the app needs (src/queries.ts), for signed-in users only, on their own rows:
--   select + insert on clients
--   select + insert on invoices
-- Nothing else is used: no update, no delete, no access for anonymous visitors,
-- and no reading or writing rows owned by someone else.

-- 1. clients: RLS was never enabled, so any role with table privileges could read,
--    change and delete every client row (names, emails, phones, addresses).
alter table public.clients enable row level security;

drop policy if exists "Users can view their clients" on public.clients;
drop policy if exists "Users can create their clients" on public.clients;

create policy "Users can view their clients"
  on public.clients for select to authenticated
  using (auth.uid() = user_id);

create policy "Users can create their clients"
  on public.clients for insert to authenticated
  with check (auth.uid() = user_id);

-- 2. invoices: the select policy let every signed-in user read every invoice,
--    and the update policy let owners change amount, status, client_id, etc.
--    Neither is used by the app.
drop policy if exists "Authenticated users can view invoices" on public.invoices;
drop policy if exists "Users can update their invoices" on public.invoices;
drop policy if exists "Users can create invoices" on public.invoices;

create policy "Users can view their invoices"
  on public.invoices for select to authenticated
  using (auth.uid() = user_id);

-- An invoice may only point at a client the same user owns.
-- The subquery runs under the clients select policy, so it only finds the user's own clients.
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

-- No update or delete policies on invoices or clients: rows cannot be changed or removed
-- through the API after they are created.

-- 3. Table privileges. Supabase grants broad privileges to anon and authenticated by default;
--    RLS is the main gate, but removing unused privileges means a missing policy cannot open access.
revoke all on public.clients, public.invoices from anon, public;
revoke all on public.clients, public.invoices from authenticated;
grant select, insert on public.clients, public.invoices to authenticated;

-- 4. Functions in public: no anonymous execute. (None are defined in the migrations yet.)
revoke execute on all functions in schema public from anon, public;
alter default privileges in schema public revoke execute on functions from anon, public;
