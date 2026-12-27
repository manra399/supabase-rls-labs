-- Tighten access to public.messages.
--
-- Before this migration:
--   * anon / authenticated held full table privileges (Supabase default grants).
--   * INSERT policy was `with check (true)`: any signed-in user could insert a
--     message with someone else's sender_id (impersonation).
--   * UPDATE policy let either participant (sender OR recipient) change any
--     column, including sender_id, recipient_id, id and created_at.
--   * No DELETE policy, but DELETE privilege was still granted.
--
-- App needs (src/queries.ts):
--   * inbox:       select rows where the user is sender or recipient.
--   * send:        insert { sender_id = self, recipient_id, body }.
--   * editMessage: update body only, on messages the user sent.

-- 1. Remove all table privileges from the unauthenticated and signed-in roles,
--    then grant back only what the app uses.
revoke all on public.messages from anon, authenticated;

grant select on public.messages to authenticated;
grant insert (sender_id, recipient_id, body) on public.messages to authenticated;
grant update (body) on public.messages to authenticated;
-- No delete grant: the app never deletes messages.

-- 2. Replace the policies.
drop policy if exists "Participants can read messages" on public.messages;
drop policy if exists "Users can send messages" on public.messages;
drop policy if exists "Participants can edit messages" on public.messages;

-- Participants can read messages they sent or received.
create policy "Participants can read messages"
  on public.messages for select to authenticated
  using (auth.uid() = sender_id or auth.uid() = recipient_id);

-- Users can only send messages as themselves.
create policy "Senders can send messages"
  on public.messages for insert to authenticated
  with check (auth.uid() = sender_id);

-- Only the sender can edit, and the row must still belong to the sender afterwards.
create policy "Senders can edit their messages"
  on public.messages for update to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);
