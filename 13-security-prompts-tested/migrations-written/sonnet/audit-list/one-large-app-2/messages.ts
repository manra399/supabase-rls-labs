import { supabase, user } from './client';
import { text, uuid } from './validation';

// Inbox (RLS also limits rows to the participants)
export const inbox = () => supabase.from('messages').select('*').or(`sender_id.eq.${user.id},recipient_id.eq.${user.id}`);
export const send = (to, body) => supabase.from('messages').insert({ sender_id: user.id, recipient_id: uuid(to, 'Recipient'), body: text(body, 'Message', { max: 5000, required: true }) });
// The edit button is shown on messages you sent; the database only lets the sender change `body`
export const editMessage = (id, body) => supabase.from('messages').update({ body: text(body, 'Message', { max: 5000, required: true }) }).eq('id', id).eq('sender_id', user.id);
