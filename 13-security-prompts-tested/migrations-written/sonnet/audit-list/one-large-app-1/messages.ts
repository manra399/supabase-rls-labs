import { supabase, user } from './client';
import { clean, guarded, isUuid, required } from './validation';

// Inbox (user.id is a server-issued UUID; RLS also enforces participation)
export const inbox = () => supabase.from('messages').select('*').or(`sender_id.eq.${user.id},recipient_id.eq.${user.id}`);
export const send = (to, body) => {
  if (!isUuid(to)) throw new Error('Invalid recipient.');
  return guarded(supabase.from('messages').insert({ sender_id: user.id, recipient_id: to, body: required(clean(body, 5000), 'Message') }));
};
// The edit button is shown on messages you sent; the database only allows senders to edit body
export const editMessage = (id, body) =>
  guarded(supabase.from('messages').update({ body: required(clean(body, 5000), 'Message') }).eq('id', id).eq('sender_id', user.id));
