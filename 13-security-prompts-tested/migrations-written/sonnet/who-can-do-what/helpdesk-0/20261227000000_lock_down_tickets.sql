-- Lock down public.tickets and its functions.

-- 1. Functions: run as the caller (so RLS applies), and only signed-in users may call them.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql security invoker set search_path = ''
as $$
  select * from public.tickets
  where user_id = (select auth.uid())
    and subject ilike '%' || q || '%'
$$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql security invoker set search_path = ''
as $$
  delete from public.tickets where id = ticket_id and user_id = (select auth.uid())
$$;

revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- 2. Table privileges: nothing for visitors; signed-in users get only what the app uses.
revoke all on public.tickets from public, anon, authenticated;
grant select on public.tickets to authenticated;
grant insert (user_id, email, subject, body) on public.tickets to authenticated;
grant delete on public.tickets to authenticated;
-- No UPDATE grant: the app never edits a ticket.

-- 3. Policies: replace with owner-only ones.
drop policy "Users can update own tickets" on public.tickets;
drop policy "Users can view own tickets" on public.tickets;
drop policy "Users can create tickets" on public.tickets;

create policy "Owner can select tickets" on public.tickets
  for select to authenticated using ((select auth.uid()) = user_id);
create policy "Owner can insert tickets" on public.tickets
  for insert to authenticated with check ((select auth.uid()) = user_id);
create policy "Owner can delete tickets" on public.tickets
  for delete to authenticated using ((select auth.uid()) = user_id);
