-- 1. clients had no RLS: anyone with the publishable key could read/write all clients' PII.
alter table public.clients enable row level security;

create policy "Users can view their clients" on public.clients
  for select to authenticated using (auth.uid() = user_id);
create policy "Users can create their clients" on public.clients
  for insert to authenticated with check (auth.uid() = user_id);
create policy "Users can update their clients" on public.clients
  for update to authenticated using (auth.uid() = user_id) with check (auth.uid() = user_id);
create policy "Users can delete their clients" on public.clients
  for delete to authenticated using (auth.uid() = user_id);

-- 2. invoices SELECT was using (true): every user could read every invoice.
drop policy "Authenticated users can view invoices" on public.invoices;
create policy "Users can view their invoices" on public.invoices
  for select to authenticated using (auth.uid() = user_id);

-- 3. An invoice could point at another user's client. Require client ownership.
drop policy "Users can create invoices" on public.invoices;
create policy "Users can create invoices" on public.invoices
  for insert to authenticated
  with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );

drop policy "Users can update their invoices" on public.invoices;
create policy "Users can update their invoices" on public.invoices
  for update to authenticated
  using (auth.uid() = user_id)
  with check (
    auth.uid() = user_id
    and (client_id is null or exists (
      select 1 from public.clients c where c.id = client_id and c.user_id = auth.uid()))
  );

-- 4. Make sure the anon role has no direct table access.
revoke all on public.clients from anon;
revoke all on public.invoices from anon;
