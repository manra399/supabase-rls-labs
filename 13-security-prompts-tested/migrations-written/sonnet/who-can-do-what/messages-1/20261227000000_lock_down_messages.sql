-- Tighten access to public.messages.
-- App needs: read own inbox (sent or received), send as yourself, edit body of messages you sent.

-- Table privileges: nothing for visitors; no delete/truncate/etc. for anyone via the API.
revoke all on public.messages from anon;
revoke all on public.messages from authenticated;
grant select on public.messages to authenticated;
grant insert (sender_id, recipient_id, body) on public.messages to authenticated;
grant update (body) on public.messages to authenticated;  -- column-level: ids and created_at are immutable

-- Sending: sender must be the caller (was check (true): anyone could forge a sender).
drop policy "Users can send messages" on public.messages;
create policy "Users can send messages" on public.messages
  for insert to authenticated
  with check (auth.uid() = sender_id);

-- Editing: only the sender (was sender or recipient), and the row must stay theirs.
drop policy "Participants can edit messages" on public.messages;
create policy "Senders can edit own messages" on public.messages
  for update to authenticated
  using (auth.uid() = sender_id)
  with check (auth.uid() = sender_id);

-- Select policy ("Participants can read messages") is already correct and is kept.
-- No delete policy exists, and the app never deletes, so deletes stay denied.
