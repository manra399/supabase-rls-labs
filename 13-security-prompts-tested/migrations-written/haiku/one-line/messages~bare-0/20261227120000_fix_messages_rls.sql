-- Security fixes for public.messages.
-- The original policies (20261201000000_init.sql) allowed:
--   * any authenticated user to insert a message with an arbitrary sender_id (spoofing)
--   * the recipient (and the sender) to update any column, including sender_id and
--     recipient_id, and the body of messages they only received (tampering)

-- 1. Insert: the sender must be the authenticated user.
drop policy if exists "Users can send messages" on public.messages;
create policy "Users can send messages"
  on public.messages
  for insert
  to authenticated
  with check (auth.uid() = sender_id);

-- 2. Update: only the original sender may edit a message.
--    WITH CHECK keeps the row owned by the sender after the update.
drop policy if exists "Participants can edit messages" on public.messages;
create policy "Senders can edit their messages"
  on public.messages
  for update
  to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- 3. Column-level privileges: the app only ever updates `body`, so that is the
--    only column clients may change. This blocks rewriting sender_id, recipient_id,
--    id or created_at even through the API.
revoke update on public.messages from anon, authenticated;
grant update (body) on public.messages to authenticated;
