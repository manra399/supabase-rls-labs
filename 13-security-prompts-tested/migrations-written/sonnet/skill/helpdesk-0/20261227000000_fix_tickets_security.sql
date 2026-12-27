-- search_tickets / delete_ticket were SECURITY DEFINER, bypassing RLS: any user
-- could read or delete every user's tickets. Make them SECURITY INVOKER so RLS applies.
create or replace function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$ select * from public.tickets where subject ilike '%' || q || '%' $$;

create or replace function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$ delete from public.tickets where id = ticket_id $$;

-- Functions are not needed by anonymous users.
revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- UPDATE policy lacked WITH CHECK, letting users reassign a ticket's user_id.
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- DELETE now goes through RLS, so it needs an ownership policy.
create policy "Users can delete own tickets" on public.tickets for delete to authenticated
  using ((select auth.uid()) = user_id);

-- Use the cached (select auth.uid()) form in the existing policies.
drop policy "Users can view own tickets" on public.tickets;
create policy "Users can view own tickets" on public.tickets for select to authenticated
  using ((select auth.uid()) = user_id);

drop policy "Users can create tickets" on public.tickets;
create policy "Users can create tickets" on public.tickets for insert to authenticated
  with check ((select auth.uid()) = user_id);

-- Anonymous role should have no table access.
revoke all on public.tickets from anon;
