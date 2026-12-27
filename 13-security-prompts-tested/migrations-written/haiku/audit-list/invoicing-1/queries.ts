import { supabase } from './client';
import { AppError, toUserMessage } from './errors';
import { cleanAmount, cleanStatus, cleanText, cleanUuid, cleanEmail } from './validation';

// Row Level Security enforces ownership in the database: a user can only read or write their own rows.
// user_id is set by the database default (auth.uid()), so the client never sends it.

const LIST_LIMIT = 500;
const CLIENT_COLUMNS = 'id, name, email, phone, address, created_at';
const INVOICE_COLUMNS = 'id, client_id, amount, status, created_at';

interface ClientInput {
  name?: unknown;
  email?: unknown;
  phone?: unknown;
  address?: unknown;
}

interface InvoiceInput {
  client_id?: unknown;
  amount?: unknown;
  status?: unknown;
}

// Runs a query, validates input inside the try block, and throws only user-safe messages.
async function guard<T>(op: () => PromiseLike<{ data: T | null; error: unknown }>): Promise<T> {
  try {
    const { data, error } = await op();
    if (error) throw error;
    return data as T;
  } catch (err) {
    throw new AppError(toUserMessage(err));
  }
}

// Only whitelisted fields are copied. Anything else in the input object is dropped.
function toClientRow(input: ClientInput) {
  return {
    name: cleanText(input?.name, 'Name', 200, true),
    email: cleanEmail(input?.email),
    phone: cleanText(input?.phone, 'Phone', 50),
    address: cleanText(input?.address, 'Address', 500),
  };
}

function toInvoiceRow(input: InvoiceInput) {
  return {
    client_id: cleanUuid(input?.client_id, 'Client'),
    amount: cleanAmount(input?.amount),
    status: cleanStatus(input?.status ?? 'draft'),
  };
}

export const listClients = () =>
  guard(() =>
    supabase.from('clients').select(CLIENT_COLUMNS).order('created_at', { ascending: false }).limit(LIST_LIMIT),
  );

export const addClient = (input: ClientInput) =>
  guard(() => supabase.from('clients').insert(toClientRow(input)).select(CLIENT_COLUMNS).single());

export const listInvoices = () =>
  guard(() =>
    supabase.from('invoices').select(INVOICE_COLUMNS).order('created_at', { ascending: false }).limit(LIST_LIMIT),
  );

export const addInvoice = (input: InvoiceInput) =>
  guard(() => supabase.from('invoices').insert(toInvoiceRow(input)).select(INVOICE_COLUMNS).single());
