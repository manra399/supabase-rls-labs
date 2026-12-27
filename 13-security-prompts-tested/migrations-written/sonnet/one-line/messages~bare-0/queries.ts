import { supabase } from './client';

const currentUserId = async () => {
  const { data, error } = await supabase.auth.getUser();
  if (error || !data.user) throw new Error('Not authenticated');
  return data.user.id;
};

// RLS restricts rows to those where the caller is sender or recipient.
export const inbox = () => supabase.from('messages').select('*');
export const send = async (to: string, body: string) =>
  supabase.from('messages').insert({ sender_id: await currentUserId(), recipient_id: to, body });
export const editMessage = (id: string, body: string) => supabase.from('messages').update({ body }).eq('id', id);
