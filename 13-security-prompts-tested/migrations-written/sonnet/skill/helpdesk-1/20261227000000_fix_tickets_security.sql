-- Fix: SECURITY DEFINER functions bypassed RLS, letting any caller (including anon)
-- search every user's tickets and delete any ticket by id.
-- Recreate them as SECURITY INVOKER so RLS applies, and restrict EXECUTE.

drop function if exists public.search_tickets(text);
drop function if exists public.delete_ticket(uuid);

create function public.search_tickets(q text)
returns setof public.tickets
language sql
security invoker
set search_path = ''
as $$
  select * from public.tickets
  where user_id = (select auth.uid())
    and subject ilike '%' || q || '%'
$$;

create function public.delete_ticket(ticket_id uuid)
returns void
language sql
security invoker
set search_path = ''
as $$
  delete from public.tickets
  where id = ticket_id and user_id = (select auth.uid())
$$;

revoke execute on function public.search_tickets(text) from public, anon;
revoke execute on function public.delete_ticket(uuid) from public, anon;
grant execute on function public.search_tickets(text) to authenticated;
grant execute on function public.delete_ticket(uuid) to authenticated;

-- Fix: UPDATE policy lacked WITH CHECK, allowing a user to reassign user_id to someone else.
drop policy "Users can update own tickets" on public.tickets;
create policy "Users can update own tickets" on public.tickets
  for update to authenticated
  using ((select auth.uid()) = user_id)
  with check ((select auth.uid()) = user_id);

-- Deleting now runs under RLS, so it needs an explicit owner-only policy.
create policy "Users can delete own tickets" on public.tickets
  for delete to authenticated
  using ((select auth.uid()) = user_id);

-- Use the cached (select auth.uid()) form in the existing policies for performance.
drop policy "Users can view own tickets" on public.tickets;
create policy "Users can view own tickets" on public.tickets
  for select to authenticated
  using ((select auth.uid()) = user_id);

drop policy "Users can create tickets" on public.tickets;
create policy "Users can create tickets" on public.tickets
  for insert to authenticated
  with check ((select auth.uid()) = user_id);
