import { supabase, getUser } from './client';

export type LeadInput = { name?: string; email: string; message?: string };
export type Result<T = unknown> = { data: T | null; error: string | null };

const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
// Strip control characters and trim; React/JSX escapes on render, so no HTML mangling here.
const clean = (s: unknown, max: number) =>
  String(s ?? '').replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim().slice(0, max);

// Generic message for users; details stay out of the UI.
const fail = (e: unknown): Result<never> => {
  console.error('request failed', (e as { code?: string })?.code);
  return { data: null, error: 'Something went wrong. Please try again.' };
};

// Contact form (signed out). Server-side RLS, constraints and rate limit enforce the same rules.
export async function submitLead(l: LeadInput): Promise<Result> {
  const email = clean(l?.email, 254).toLowerCase();
  if (!EMAIL_RE.test(email)) return { data: null, error: 'Please enter a valid email address.' };
  const row = { email, name: clean(l?.name, 100) || null, message: clean(l?.message, 2000) || null };
  const { error } = await supabase.from('leads').insert(row);
  if (error) {
    if (error.message?.startsWith('Too many submissions')) return { data: null, error: 'Too many submissions, please try again later.' };
    return fail(error);
  }
  return { data: null, error: null };
}

// Staff dashboard; customers have accounts too, but only people in the staff table use this page.
// UI checks are convenience only: RLS (public.is_staff()) is what actually protects leads.
export async function isStaff(): Promise<boolean> {
  const user = await getUser();
  if (!user) return false;
  const { data } = await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle();
  return !!data;
}

export async function listLeads(): Promise<Result<unknown[]>> {
  const { data, error } = await supabase
    .from('leads')
    .select('id,name,email,message,created_at')
    .order('created_at', { ascending: false })
    .limit(500);
  return error ? fail(error) : { data, error: null };
}
// integrations is read only by the send-mail Edge Function with the service role key
