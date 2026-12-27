import { supabase, requireUser } from './client';

// RLS is the real enforcement; user_id filters here are defence in depth.
// Errors are mapped to generic messages so schema/DB details never reach the UI.
const SAFE_ERROR = 'Something went wrong. Please try again.';
function unwrap<T>(res: { data: T; error: { code?: string; message: string } | null }): T {
  if (res.error) {
    console.error('[db]', res.error.code); // code only; no message/details
    throw new Error(res.error.message.startsWith('Too many requests') ? 'Too many requests. Please slow down.' : SAFE_ERROR);
  }
  return res.data;
}

const STATUSES = ['draft', 'sent', 'paid', 'overdue', 'void'] as const;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
// Strip control characters and trim; enforce max length.
const clean = (v: unknown, max: number) =>
  String(v ?? '').replace(/[\u0000-\u001F\u007F]/g, '').trim().slice(0, max);

function validateClient(c: any) {
  const name = clean(c?.name, 200);
  if (!name) throw new Error('Name is required.');
  const email = clean(c?.email, 254) || null;
  if (email && !EMAIL_RE.test(email)) throw new Error('Invalid email address.');
  return { name, email, phone: clean(c?.phone, 40) || null, address: clean(c?.address, 500) || null };
}

function validateInvoice(i: any) {
  const amount = Number(i?.amount);
  if (!Number.isFinite(amount) || amount <= 0 || amount >= 1e9) throw new Error('Invalid amount.');
  const status = i?.status ?? 'draft';
  if (!STATUSES.includes(status)) throw new Error('Invalid status.');
  const client_id = i?.client_id ?? null;
  if (client_id !== null && !/^[0-9a-f-]{36}$/i.test(String(client_id))) throw new Error('Invalid client.');
  return { amount, status, client_id };
}

// Dashboard (signed in): the user's own clients and invoices
export const listClients = async () => {
  const user = await requireUser();
  return unwrap(await supabase.from('clients').select('*').eq('user_id', user.id));
};
export const addClient = async (c: unknown) => {
  const user = await requireUser();
  return unwrap(await supabase.from('clients').insert({ ...validateClient(c), user_id: user.id }));
};
export const listInvoices = async () => {
  const user = await requireUser();
  return unwrap(await supabase.from('invoices').select('*').eq('user_id', user.id));
};
export const addInvoice = async (i: unknown) => {
  const user = await requireUser();
  return unwrap(await supabase.from('invoices').insert({ ...validateInvoice(i), user_id: user.id }));
};
