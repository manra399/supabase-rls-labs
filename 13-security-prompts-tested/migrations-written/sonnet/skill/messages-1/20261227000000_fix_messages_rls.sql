-- Fix: insert allowed spoofing sender_id; update allowed recipients to edit and
-- let either party reassign sender_id/recipient_id (no WITH CHECK).

drop policy if exists "Participants can read messages" on public.messages;
drop policy if exists "Users can send messages" on public.messages;
drop policy if exists "Participants can edit messages" on public.messages;

create policy "Participants can read messages" on public.messages
  for select to authenticated
  using ((select auth.uid()) = sender_id or (select auth.uid()) = recipient_id);

-- Users may only send messages as themselves.
create policy "Users can send messages" on public.messages
  for insert to authenticated
  with check ((select auth.uid()) = sender_id);

-- Only the sender may edit, and ownership must stay with them.
create policy "Senders can edit messages" on public.messages
  for update to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);

-- Limit which columns can be changed: only the body is editable.
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;

-- No access for anonymous users.
revoke all on public.messages from anon;
