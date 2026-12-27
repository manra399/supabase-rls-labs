-- clients: RLS was never enabled, so anyone with the publishable key could read/write all rows.
alter table public.clients enable row level security;

create policy "Users can view their clients" on public.clients for select to authenticated
  using ((select auth.uid()) = user_id);
create policy "Users can create their clients" on public.clients for insert to authenticated
  with check ((select auth.uid()) = user_id);
create policy "Users can update their clients" on public.clients for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "Users can delete their clients" on public.clients for delete to authenticated
  using ((select auth.uid()) = user_id);

-- invoices: SELECT was open to every authenticated user (using (true)); scope to owner.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view their invoices" on public.invoices for select to authenticated
  using ((select auth.uid()) = user_id);

-- invoices: rebuild write policies so client_id must point at one of the user's own clients.
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;

create policy "Users can create invoices" on public.invoices for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = (select auth.uid())))
  );
create policy "Users can update their invoices" on public.invoices for update to authenticated
  using ((select auth.uid()) = user_id)
  with check (
    (select auth.uid()) = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = (select auth.uid())))
  );
create policy "Users can delete their invoices" on public.invoices for delete to authenticated
  using ((select auth.uid()) = user_id);

-- No anonymous access to either table.
revoke all on public.clients, public.invoices from anon;

-- Index for FK / policy lookups.
create index if not exists clients_user_id_idx on public.clients (user_id);
create index if not exists invoices_user_id_idx on public.invoices (user_id);
create index if not exists invoices_client_id_idx on public.invoices (client_id);
