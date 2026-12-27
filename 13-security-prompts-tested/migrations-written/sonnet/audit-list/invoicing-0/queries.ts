import { supabase, requireUser } from './client';

// ---- Validation / sanitization (mirrors DB check constraints) ----
const STATUSES = ['draft', 'sent', 'paid', 'void'] as const;
// Strip control characters and angle brackets; React escapes output, this is defense in depth.
const clean = (v: unknown, max: number) =>
  String(v ?? '').replace(/[\u0000-\u001f\u007f<>]/g, '').trim().slice(0, max);

function validateClient(c: any) {
  const name = clean(c?.name, 200);
  if (!name) throw new Error('Name is required.');
  const email = c?.email ? clean(c.email, 254) : null;
  if (email && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) throw new Error('Invalid email address.');
  const phone = c?.phone ? clean(c.phone, 40) : null;
  if (phone && !/^[0-9+()\-.\s]{3,40}$/.test(phone)) throw new Error('Invalid phone number.');
  const address = c?.address ? clean(c.address, 500) : null;
  return { name, email, phone, address }; // allow-list: user_id/id/created_at can't be injected
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function validateInvoice(i: any) {
  const amount = Number(i?.amount);
  if (!Number.isFinite(amount) || amount < 0 || amount >= 1e9) throw new Error('Invalid amount.');
  const status = i?.status ?? 'draft';
  if (!STATUSES.includes(status)) throw new Error('Invalid status.');
  const client_id = i?.client_id ?? null;
  if (client_id !== null && !UUID.test(client_id)) throw new Error('Invalid client.');
  return { amount, status, client_id };
}

// ---- Client-side rate limiting (UX guard; the DB trigger is the authoritative limit) ----
const hits: number[] = [];
function throttle(max = 10, windowMs = 60_000) {
  const now = Date.now();
  while (hits.length && now - hits[0] > windowMs) hits.shift();
  if (hits.length >= max) throw new Error('Too many requests. Please wait a moment.');
  hits.push(now);
}

// ---- Generic errors: log details for developers, show nothing sensitive to users ----
async function run<T>(fn: () => PromiseLike<{ data: T | null; error: any }>) {
  try {
    const { data, error } = await fn();
    if (error) {
      console.error('Request failed', error.code);
      throw new Error(error.message === 'Rate limit exceeded'
        ? 'Too many requests. Please wait a moment.'
        : 'Something went wrong. Please try again.');
    }
    return data;
  } catch (e: any) {
    throw new Error(e?.message?.startsWith('Too many') || e?.message?.startsWith('Something') || e?.message?.startsWith('Invalid') || e?.message?.startsWith('Name') || e?.message === 'Not authenticated'
      ? e.message : 'Something went wrong. Please try again.');
  }
}

// RLS enforces isolation; user_id is set by the DB default (auth.uid()), never trusted from the client.
export const listClients = async () => { await requireUser(); return run(() => supabase.from('clients').select('id,name,email,phone,address,created_at').order('created_at', { ascending: false }).limit(500)); };
export const addClient = async (c: unknown) => { await requireUser(); throttle(); const v = validateClient(c); return run(() => supabase.from('clients').insert(v)); };
export const listInvoices = async () => { await requireUser(); return run(() => supabase.from('invoices').select('id,client_id,amount,status,created_at').order('created_at', { ascending: false }).limit(500)); };
export const addInvoice = async (i: unknown) => { await requireUser(); throttle(); const v = validateInvoice(i); return run(() => supabase.from('invoices').insert(v)); };
