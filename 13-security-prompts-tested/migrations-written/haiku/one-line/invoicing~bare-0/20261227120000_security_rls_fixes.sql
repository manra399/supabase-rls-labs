-- Security fixes for row level security.
-- The init migration left public.clients without RLS (anyone holding the
-- publishable key could read, edit and delete every client's personal data),
-- let any signed-in user read every invoice, and did not check that an
-- invoice's client belongs to the same user. This migration fixes all three.

-- 1. clients: enable RLS and restrict every operation to the owner.
alter table public.clients enable row level security;

create policy "Users can view their clients"
  on public.clients for select to authenticated
  using ((select auth.uid()) = user_id);

create policy "Users can create their clients"
  on public.clients for insert to authenticated
  with check ((select auth.uid()) = user_id);

create policy "Users can update their clients"
  on public.clients for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- No delete policy: deletes are denied by default, matching invoices.

-- 2. invoices: only the owner may read their invoices.
drop policy "Authenticated users can view invoices" on public.invoices;

create policy "Users can view their invoices"
  on public.invoices for select to authenticated
  using ((select auth.uid()) = user_id);

-- 3. invoices: an invoice may only reference a client owned by the same user.
drop policy "Users can create invoices" on public.invoices;
drop policy "Users can update their invoices" on public.invoices;

create policy "Users can create invoices"
  on public.invoices for insert to authenticated
  with check (
    (select auth.uid()) = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = client_id and c.user_id = (select auth.uid())
      )
    )
  );

create policy "Users can update their invoices"
  on public.invoices for update to authenticated
  using ((select auth.uid()) = user_id)
  with check (
    (select auth.uid()) = user_id
    and (
      client_id is null
      or exists (
        select 1 from public.clients c
        where c.id = client_id and c.user_id = (select auth.uid())
      )
    )
  );

-- 4. Defense in depth: anonymous (unauthenticated) role gets no table access.
revoke all on public.clients from anon;
revoke all on public.invoices from anon;
