import { supabase, user } from './client';
import { LIMITS, ValidationError, isUuid, requireText } from './validation';

// Inbox
export const inbox = () => supabase.from('messages').select('*').or(`sender_id.eq.${user.id},recipient_id.eq.${user.id}`);
export const send = (to, body) => {
  if (!isUuid(to)) throw new ValidationError('Choose a recipient.');
  return supabase.from('messages').insert({
    sender_id: user.id,
    recipient_id: to,
    body: requireText(body, 'Message', LIMITS.text),
  });
};
// The edit button is shown on messages you sent. Only the sender may edit; only the body changes.
export const editMessage = (id, body) => {
  if (!isUuid(id)) throw new ValidationError('Message not found.');
  return supabase.from('messages').update({ body: requireText(body, 'Message', LIMITS.text) }).eq('id', id).eq('sender_id', user.id);
};
