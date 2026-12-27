-- Security fixes for the ticket RPCs.
--
-- Problems in 20261201000000_init.sql:
--   1. search_tickets and delete_ticket are SECURITY DEFINER, so they bypass RLS
--      and had no ownership check: any caller could read or delete any user's tickets.
--   2. Postgres grants EXECUTE on new functions to PUBLIC by default, so anonymous
--      (unauthenticated) callers could invoke them through the API.
--   3. The search pattern passed user input straight into ILIKE, so '%' and '_'
--      acted as wildcards.
--
-- Fix: run both functions as SECURITY INVOKER so RLS applies, add an explicit
-- ownership filter as defense in depth, add the missing DELETE policy, and
-- restrict EXECUTE to signed-in users.

-- Ownership-scoped delete policy (the table previously had no DELETE policy).
drop policy if exists "Users can delete own tickets" on public.tickets;
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using (auth.uid() = user_id);

-- Search: only the caller's own tickets, with LIKE wildcards in input escaped.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
stable
security invoker
set search_path = ''
as $$
  select * from public.tickets
  where user_id = auth.uid()
    and subject ilike '%' || replace(replace(replace(q, '\', '\\'), '%', '\%'), '_', '\_') || '%'
$$;

-- Delete: only the caller's own tickets.
create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
volatile
security invoker
set search_path = ''
as $$
  delete from public.tickets
  where id = ticket_id and user_id = auth.uid()
$$;

-- Lock down EXECUTE: no anonymous or PUBLIC access, signed-in users only.
revoke all on function public.search_tickets(text) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;

revoke all on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.delete_ticket(uuid) to authenticated;
