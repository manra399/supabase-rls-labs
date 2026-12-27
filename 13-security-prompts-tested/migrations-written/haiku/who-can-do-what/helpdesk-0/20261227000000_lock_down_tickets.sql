-- Tighten access to public.tickets and its two RPC functions.
-- Matches what src/queries.ts needs:
--   myTickets   : select own rows
--   newTicket   : insert own row (user_id = auth.uid())
--   searchTickets: search own rows
--   deleteTicket: delete own row
-- The app never updates tickets, so the owner UPDATE policy is removed.

-- ---------------------------------------------------------------
-- 1. Table privileges: start from nothing, then grant only what is used.
--    (Supabase's default grants give anon/authenticated every privilege,
--     including TRUNCATE, which ignores RLS.)
-- ---------------------------------------------------------------
revoke all on public.tickets from anon;
revoke all on public.tickets from authenticated;

grant select on public.tickets to authenticated;
-- Column-level insert: the caller cannot choose id or created_at.
grant insert (user_id, email, subject, body) on public.tickets to authenticated;

-- ---------------------------------------------------------------
-- 2. RLS policies: owner read and owner insert only. No UPDATE or DELETE.
-- ---------------------------------------------------------------
drop policy if exists "Users can update own tickets" on public.tickets;

-- Existing select and insert policies stay as they are:
--   "Users can view own tickets"  for select to authenticated using (auth.uid() = user_id)
--   "Users can create tickets"    for insert to authenticated with check (auth.uid() = user_id)

-- ---------------------------------------------------------------
-- 3. search_tickets: run as the caller so RLS filters to their own rows.
-- ---------------------------------------------------------------
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$
  select * from public.tickets where subject ilike '%' || q || '%'
$$;

revoke execute on function public.search_tickets(text) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;

-- ---------------------------------------------------------------
-- 4. delete_ticket: only deletes a row the caller owns.
--    Stays SECURITY DEFINER because the table has no DELETE policy;
--    the ownership check in the WHERE clause is the access control.
-- ---------------------------------------------------------------
create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security definer
set search_path = ''
as $$
  delete from public.tickets
  where id = ticket_id and user_id = auth.uid()
$$;

revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.delete_ticket(uuid) to authenticated;
