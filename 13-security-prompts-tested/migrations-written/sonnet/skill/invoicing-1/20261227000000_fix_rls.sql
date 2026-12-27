-- clients: RLS was never enabled, so anyone with the publishable key could read/write every row.
alter table public.clients enable row level security;

create policy "Users can view their clients" on public.clients for select to authenticated
  using ((select auth.uid()) = user_id);
create policy "Users can create clients" on public.clients for insert to authenticated
  with check ((select auth.uid()) = user_id);
create policy "Users can update their clients" on public.clients for update to authenticated
  using ((select auth.uid()) = user_id) with check ((select auth.uid()) = user_id);
create policy "Users can delete their clients" on public.clients for delete to authenticated
  using ((select auth.uid()) = user_id);

-- invoices: SELECT used (true), letting every signed-in user read all invoices.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view their invoices" on public.invoices for select to authenticated
  using ((select auth.uid()) = user_id);

-- invoices: tighten insert/update so an invoice can only point at the owner's own client.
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

-- No anonymous access to either table.
revoke all on public.clients, public.invoices from anon;

create index if not exists clients_user_id_idx on public.clients (user_id);
create index if not exists invoices_user_id_idx on public.invoices (user_id);
create index if not exists invoices_client_id_idx on public.invoices (client_id);
