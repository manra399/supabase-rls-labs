import { supabase, requireUser } from './client';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_BODY = 5000;

function cleanBody(body: unknown): string {
  if (typeof body !== 'string') throw new Error('Invalid message.');
  const b = body.trim();
  if (b.length < 1 || b.length > MAX_BODY) throw new Error('Message must be 1-5000 characters.');
  return b; // Render as text (never innerHTML) to prevent XSS.
}
function cleanId(id: unknown): string {
  if (typeof id !== 'string' || !UUID.test(id)) throw new Error('Invalid id.');
  return id;
}

// Log details server-side/dev console only; return generic messages to the UI.
function safe<T>(res: { data: T | null; error: any }): T {
  if (res.error) {
    if (import.meta.env.DEV) console.error(res.error);
    throw new Error(res.error.code === 'P0001' ? 'You are sending messages too quickly.' : 'Request failed. Please try again.');
  }
  return res.data as T;
}

// Inbox: RLS already restricts rows to participants; the filter is just for clarity.
export const inbox = async () => {
  const user = await requireUser();
  return safe(await supabase.from('messages')
    .select('id, sender_id, recipient_id, body, created_at')
    .or(`sender_id.eq.${cleanId(user.id)},recipient_id.eq.${cleanId(user.id)}`)
    .order('created_at', { ascending: false })
    .limit(200));
};

export const send = async (to: string, body: string) => {
  const user = await requireUser();
  return safe(await supabase.from('messages')
    .insert({ sender_id: user.id, recipient_id: cleanId(to), body: cleanBody(body) }));
};

// Only the sender may edit (enforced by RLS + column grants); filter on sender too.
export const editMessage = async (id: string, body: string) => {
  const user = await requireUser();
  return safe(await supabase.from('messages')
    .update({ body: cleanBody(body) })
    .eq('id', cleanId(id))
    .eq('sender_id', user.id));
};
