-- Security hardening for public.tickets and its RPCs.
--
-- Problems fixed:
--  * search_tickets / delete_ticket were SECURITY DEFINER, so they bypassed RLS.
--    search_tickets returned every user's tickets and delete_ticket deleted any ticket.
--  * SECURITY DEFINER functions in public are executable by PUBLIC (anon included).
--  * The UPDATE policy had no WITH CHECK, so a user could reassign a ticket to another user_id.
--  * anon had default table privileges on tickets with no reason to use them.

-- 1. UPDATE: check both the old and new owner so tickets cannot be reassigned.
drop policy if exists "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- 2. DELETE: owners may delete their own tickets (RLS now enforces this).
drop policy if exists "Users can delete own tickets" on public.tickets;
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- 3. search_tickets: run as the caller so RLS applies, and filter to the caller's rows.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
stable
security invoker
set search_path = ''
as $$
  select * from public.tickets
  where user_id = (select auth.uid())
    and subject ilike '%' || q || '%'
$$;

-- 4. delete_ticket: run as the caller and only match the caller's own tickets.
create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets
  where id = ticket_id
    and user_id = (select auth.uid())
$$;

-- 5. Remove the default PUBLIC/anon execute right; only signed-in users may call these.
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- 6. anon has no legitimate use for the tickets table.
revoke all on public.tickets from anon;
