import { supabase, currentUserId } from './client';
import { guard } from './errors';
import { text, uuid } from './validation';

// Inbox
export const inbox = () =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('messages').select('*').or(`sender_id.eq.${me},recipient_id.eq.${me}`);
  });

export const send = (to: unknown, body: unknown) =>
  guard(async () => {
    const me = await currentUserId();
    return supabase.from('messages').insert({
      sender_id: me,
      recipient_id: uuid(to, 'Recipient'),
      body: text(body, 'Message', { max: 10000 }),
    });
  });

// The edit button is shown on messages you sent. RLS allows edits by the sender only, and only the body column.
export const editMessage = (id: unknown, body: unknown) =>
  guard(async () =>
    supabase.from('messages').update({ body: text(body, 'Message', { max: 10000 }) }).eq('id', uuid(id, 'Message')),
  );
