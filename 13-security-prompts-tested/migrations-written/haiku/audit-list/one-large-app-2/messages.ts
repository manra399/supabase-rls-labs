import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { cleanText, requireUuid } from './validation';

// Inbox
export const inbox = () => guard(() => {
  const me = currentUserId();
  return supabase.from('messages').select('*')
    .or(`sender_id.eq.${me},recipient_id.eq.${me}`)
    .order('created_at', { ascending: false })
    .limit(200);
});
export const send = (to, body) => guard(() => supabase.from('messages').insert({
  sender_id: currentUserId(),
  recipient_id: requireUuid(to, 'Recipient'),
  body: cleanText(body, { field: 'Message', max: 5000, required: true }),
}));
// The edit button is shown on messages you sent. RLS also limits updates to the sender.
export const editMessage = (id, body) => guard(() => supabase.from('messages')
  .update({ body: cleanText(body, { field: 'Message', max: 5000, required: true }) })
  .eq('id', requireUuid(id, 'Message')));
