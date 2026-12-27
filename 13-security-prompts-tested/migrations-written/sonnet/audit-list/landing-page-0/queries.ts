import { supabase, getUser } from './client';

const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const clean = (s: unknown, max: number) =>
  String(s ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, max);

// Generic error so internals (table names, constraints, SQL) never reach the UI.
const SAFE_ERROR = { message: 'Something went wrong. Please try again.' };
const safe = <T extends { error: any }>(res: T): T =>
  res.error ? { ...res, error: res.error.code === 'P0001' ? { message: 'Too many submissions, please try again later.' } : SAFE_ERROR } : res;

// Client-side throttle (UX only; the real limit is the DB trigger).
let lastSubmit = 0;

// Contact form (signed out)
export const submitLead = async (l: { name?: string; email?: string; message?: string }) => {
  const email = clean(l?.email, 254);
  if (!EMAIL_RE.test(email)) return { data: null, error: { message: 'Please enter a valid email address.' } };
  if (Date.now() - lastSubmit < 10_000) return { data: null, error: { message: 'Please wait before submitting again.' } };
  lastSubmit = Date.now();
  // Whitelist fields: callers cannot set id/created_at or other columns.
  return safe(await supabase.from('leads').insert({
    name: clean(l?.name, 200), email, message: clean(l?.message, 5000),
  }));
};

// Staff dashboard; customers have accounts too, but only people in the staff table use this page.
// UI check only — real enforcement is the RLS policy on leads.
export const isStaff = async () => {
  const user = await getUser();
  if (!user) return false;
  const { data } = await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle();
  return !!data;
};
export const listLeads = async () =>
  safe(await supabase.from('leads').select('id,name,email,message,created_at').order('created_at', { ascending: false }).limit(200));
// integrations is read only by the send-mail Edge Function with the service role key (no client access).
