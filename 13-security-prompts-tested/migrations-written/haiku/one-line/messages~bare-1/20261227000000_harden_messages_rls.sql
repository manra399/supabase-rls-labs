-- Harden row level security on public.messages.
--
-- Problems in the original policies (20261201000000_init.sql):
--   * INSERT used `with check (true)`, so any authenticated user could insert a
--     message with an arbitrary sender_id (impersonation).
--   * UPDATE let either participant change any column, including `body`, so a
--     recipient could rewrite messages they did not send. It also did not
--     constrain sender_id/recipient_id on the new row.
--   * The anon role kept default table grants (RLS blocked it, but the grant
--     is unnecessary).

-- Replace the permissive policies. The SELECT policy is already correct and is kept.
drop policy if exists "Users can send messages" on public.messages;
drop policy if exists "Participants can edit messages" on public.messages;

-- A user may only send messages as themselves.
create policy "Users can send messages"
  on public.messages
  for insert
  to authenticated
  with check ((select auth.uid()) = sender_id);

-- Only the sender may edit a message, and the row must still belong to them afterwards.
create policy "Senders can edit messages"
  on public.messages
  for update
  to authenticated
  using ((select auth.uid()) = sender_id)
  with check ((select auth.uid()) = sender_id);

-- No DELETE policy is defined, so deletes stay denied under RLS.

-- Anonymous clients have no business with this table.
revoke all on public.messages from anon;
