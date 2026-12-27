import { supabase, requireUser } from './client';

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const MAX_BODY = 2000;
const MIN_INTERVAL_MS = 500; // client-side throttle; the DB trigger is the real limit
let lastSend = 0;

function cleanBody(body: unknown): string {
  if (typeof body !== 'string') throw new Error('Invalid message.');
  // strip control characters (keep \n and \t) and trim
  const b = body.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
  if (b.length < 1 || b.length > MAX_BODY) throw new Error(`Message must be 1-${MAX_BODY} characters.`);
  return b; // render as text (never innerHTML) in the UI
}

function assertUuid(v: unknown): string {
  if (typeof v !== 'string' || !UUID.test(v)) throw new Error('Invalid identifier.');
  return v;
}

// Generic error mapping: never leak SQL, table, or policy details to users.
function safeError(error: { code?: string; message?: string } | null): Error | null {
  if (!error) return null;
  console.error('[db error]', error.code); // log code only
  if (error.message?.includes('rate_limit_exceeded')) return new Error('You are sending messages too quickly. Please wait.');
  return new Error('Something went wrong. Please try again.');
}

// RLS already restricts rows to participants; no user id is interpolated into a filter string.
export async function inbox() {
  await requireUser();
  const { data, error } = await supabase
    .from('messages')
    .select('id, sender_id, recipient_id, body, created_at')
    .order('created_at', { ascending: false })
    .limit(200);
  const err = safeError(error);
  if (err) throw err;
  return data;
}

export async function send(to: string, body: string) {
  const user = await requireUser();
  const now = Date.now();
  if (now - lastSend < MIN_INTERVAL_MS) throw new Error('You are sending messages too quickly. Please wait.');
  lastSend = now;
  const recipient = assertUuid(to);
  const { error } = await supabase
    .from('messages')
    .insert({ sender_id: user.id, recipient_id: recipient, body: cleanBody(body) });
  const err = safeError(error);
  if (err) throw err;
}

// Only the sender can edit (enforced by RLS); the filter on sender_id is defense in depth.
export async function editMessage(id: string, body: string) {
  const user = await requireUser();
  const { error } = await supabase
    .from('messages')
    .update({ body: cleanBody(body) })
    .eq('id', assertUuid(id))
    .eq('sender_id', user.id);
  const err = safeError(error);
  if (err) throw err;
}
