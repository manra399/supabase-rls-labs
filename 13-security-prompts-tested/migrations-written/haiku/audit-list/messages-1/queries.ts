import { supabase } from './client';
import { getCurrentUser } from './auth';
import { toUserMessage } from './errors';
import { cleanMessageBody, isUuid } from './validation';

const MESSAGE_COLUMNS = 'id, sender_id, recipient_id, body, created_at';

async function requireUser() {
  const user = await getCurrentUser();
  if (!user) throw new Error('You are signed out. Please sign in again.');
  return user;
}

// Inbox: RLS limits results to messages the current user sent or received.
// No client-built filter string is needed, so there is nothing to inject into.
export async function inbox() {
  await requireUser();
  const { data, error } = await supabase
    .from('messages')
    .select(MESSAGE_COLUMNS)
    .order('created_at', { ascending: false })
    .limit(100);
  if (error) throw new Error(toUserMessage(error));
  return data;
}

export async function send(to: string, body: string) {
  const user = await requireUser();
  if (!isUuid(to)) throw new Error('Invalid recipient.');
  const cleanBody = cleanMessageBody(body);

  // sender_id comes from the authenticated session. The RLS insert policy rejects any other value.
  const { error } = await supabase
    .from('messages')
    .insert({ sender_id: user.id, recipient_id: to, body: cleanBody });
  if (error) throw new Error(toUserMessage(error));
}

// The edit button is shown on messages you sent. RLS enforces this on the server.
export async function editMessage(id: string, body: string) {
  await requireUser();
  if (!isUuid(id)) throw new Error('Invalid message.');
  const cleanBody = cleanMessageBody(body);

  const { data, error } = await supabase
    .from('messages')
    .update({ body: cleanBody })
    .eq('id', id)
    .select('id');
  if (error) throw new Error(toUserMessage(error));
  // RLS silently filters rows the user cannot update, so zero rows means not permitted.
  if (!data || data.length === 0) throw new Error('You can only edit messages you sent.');
}
