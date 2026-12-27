import { supabase } from './client';
import { getCurrentUserId } from './auth';
import { toSafeError } from './errors';
import { validateClient, validateInvoice } from './validation';

// Every query is also restricted by Row Level Security in the database.
// The explicit user_id filters below are defence in depth, not the access control.
// Inputs are validated and whitelisted before they are sent, and errors are
// mapped to safe messages.

const LIST_LIMIT = 200;
const NOT_SIGNED_IN = 'Please sign in to continue.';

export type Outcome<T> = { data: T | null; error: string | null };

const CLIENT_COLUMNS = 'id, name, email, phone, address, created_at';
const INVOICE_COLUMNS = 'id, client_id, amount, status, created_at';

export async function listClients(): Promise<Outcome<unknown[]>> {
  const userId = await getCurrentUserId();
  if (!userId) return { data: null, error: NOT_SIGNED_IN };

  const { data, error } = await supabase
    .from('clients')
    .select(CLIENT_COLUMNS)
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
    .limit(LIST_LIMIT);
  if (error) return { data: null, error: toSafeError(error) };
  return { data: data ?? [], error: null };
}

export async function addClient(input: unknown): Promise<Outcome<unknown>> {
  const v = validateClient(input);
  if (!v.ok) return { data: null, error: v.error };

  const userId = await getCurrentUserId();
  if (!userId) return { data: null, error: NOT_SIGNED_IN };

  const { data, error } = await supabase
    .from('clients')
    .insert({ ...v.value, user_id: userId })
    .select(CLIENT_COLUMNS)
    .single();
  if (error) return { data: null, error: toSafeError(error) };
  return { data, error: null };
}

export async function listInvoices(): Promise<Outcome<unknown[]>> {
  const userId = await getCurrentUserId();
  if (!userId) return { data: null, error: NOT_SIGNED_IN };

  const { data, error } = await supabase
    .from('invoices')
    .select(INVOICE_COLUMNS)
    .eq('user_id', userId)
    .order('created_at', { ascending: false })
    .limit(LIST_LIMIT);
  if (error) return { data: null, error: toSafeError(error) };
  return { data: data ?? [], error: null };
}

export async function addInvoice(input: unknown): Promise<Outcome<unknown>> {
  const v = validateInvoice(input);
  if (!v.ok) return { data: null, error: v.error };

  const userId = await getCurrentUserId();
  if (!userId) return { data: null, error: NOT_SIGNED_IN };

  // The database also rejects a client_id that belongs to another user.
  const { data, error } = await supabase
    .from('invoices')
    .insert({ ...v.value, user_id: userId })
    .select(INVOICE_COLUMNS)
    .single();
  if (error) return { data: null, error: toSafeError(error) };
  return { data, error: null };
}
