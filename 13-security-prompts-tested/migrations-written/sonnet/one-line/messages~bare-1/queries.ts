import { supabase, getUserId } from './client';

// RLS restricts rows to the caller's own messages; the filter is for clarity.
export const inbox = async () => {
  const id = await getUserId();
  return supabase.from('messages').select('*').or(`sender_id.eq.${id},recipient_id.eq.${id}`);
};
export const send = async (to: string, body: string) => {
  const id = await getUserId();
  return supabase.from('messages').insert({ sender_id: id, recipient_id: to, body });
};
// RLS allows only the sender to edit; the sender filter makes that explicit.
export const editMessage = async (id: string, body: string) => {
  const uid = await getUserId();
  return supabase.from('messages').update({ body }).eq('id', id).eq('sender_id', uid);
};
