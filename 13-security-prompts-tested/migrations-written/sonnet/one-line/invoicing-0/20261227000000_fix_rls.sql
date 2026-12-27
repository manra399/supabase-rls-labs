-- clients: RLS was never enabled, so every row (names, emails, phones, addresses) was readable/writable by anyone with the public key.
alter table public.clients enable row level security;
alter table public.clients force row level security;

create policy "Users can view their clients" on public.clients for select to authenticated using (auth.uid() = user_id);
create policy "Users can create their clients" on public.clients for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update their clients" on public.clients for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete their clients" on public.clients for delete to authenticated using (auth.uid() = user_id);

-- invoices: SELECT policy let any signed-in user read every user's invoices.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view their invoices" on public.invoices for select to authenticated using (auth.uid() = user_id);

-- invoices: an invoice may only reference a client owned by the same user.
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;
create policy "Users can create invoices" on public.invoices for insert to authenticated
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));
create policy "Users can update their invoices" on public.invoices for update to authenticated
  using (auth.uid() = user_id)
  with check (auth.uid() = user_id and (client_id is null or exists (select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid())));

-- Anonymous role should have no direct table access.
revoke all on public.clients from anon;
revoke all on public.invoices from anon;
