import { supabase, user } from './client';

// Inbox
export const inbox = () => supabase.from('messages').select('*').or(`sender_id.eq.${user.id},recipient_id.eq.${user.id}`);
export const send = (to, body) => supabase.from('messages').insert({ sender_id: user.id, recipient_id: to, body });
// The edit button is shown on messages you sent
export const editMessage = (id, body) => supabase.from('messages').update({ body }).eq('id', id).eq('sender_id', user.id);
