import { supabase, getCurrentUserId } from './client';
import { toUserError } from './errors';
import { isUuid, validateMessageBody } from './validation';

export type Message = {
  id: string;
  sender_id: string;
  recipient_id: string;
  body: string;
  created_at: string;
};

export type Result<T> = { data: T; error: null } | { data: null; error: string };

const ok = <T>(data: T): Result<T> => ({ data, error: null });
const fail = <T = never>(error: string): Result<T> => ({ data: null, error });
const SIGN_IN_AGAIN = 'Your session has ended. Please sign in again.';

// Inbox: RLS already limits rows to messages where the caller is sender or
// recipient, so no client-side filter string is built.
export async function inbox(): Promise<Result<Message[]>> {
  if (!(await getCurrentUserId())) return fail(SIGN_IN_AGAIN);

  const { data, error } = await supabase
    .from('messages')
    .select('id, sender_id, recipient_id, body, created_at')
    .order('created_at', { ascending: false })
    .limit(100);

  if (error) return fail(toUserError(error, 'inbox'));
  return ok(data ?? []);
}

export async function send(to: string, body: string): Promise<Result<true>> {
  const uid = await getCurrentUserId();
  if (!uid) return fail(SIGN_IN_AGAIN);
  if (!isUuid(to)) return fail('Choose a valid recipient.');

  const checked = validateMessageBody(body);
  if (checked.error !== undefined) return fail(checked.error);

  // sender_id is set from the verified session, never from user input.
  const { error } = await supabase
    .from('messages')
    .insert({ sender_id: uid, recipient_id: to, body: checked.value });

  if (error) return fail(toUserError(error, 'send'));
  return ok(true);
}

// Only the sender can edit, and only the body. The sender_id filter is extra
// defense on top of RLS.
export async function editMessage(id: string, body: string): Promise<Result<true>> {
  const uid = await getCurrentUserId();
  if (!uid) return fail(SIGN_IN_AGAIN);
  if (!isUuid(id)) return fail('Message not found.');

  const checked = validateMessageBody(body);
  if (checked.error !== undefined) return fail(checked.error);

  const { data, error } = await supabase
    .from('messages')
    .update({ body: checked.value })
    .eq('id', id)
    .eq('sender_id', uid)
    .select('id');

  if (error) return fail(toUserError(error, 'edit'));
  if (!data || data.length === 0) {
    return fail("Message not found, or you can only edit messages you sent.");
  }
  return ok(true);
}
