import { supabase } from './client';
import { getCurrentUser } from './auth';
import { reportError, toUserMessage } from './errors';
import { sanitizeSearchTerm, validateTicketInput, type TicketInput } from './validation';

export interface Ticket {
  id: string;
  subject: string;
  body: string | null;
  email: string | null;
  created_at: string;
}

// Every call returns a user-safe message in `error`, never a raw database error.
export interface Result<T> {
  data: T | null;
  error: string | null;
}

const TICKET_COLUMNS = 'id, subject, body, email, created_at';
const PAGE_SIZE = 100;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

function fail<T>(context: string, error: unknown): Result<T> {
  reportError(context, error);
  return { data: null, error: toUserMessage(error) };
}

// The database (RLS) enforces ownership. The explicit user_id filter is an
// extra layer, and it keeps admin read access from leaking into this list.
export async function listMyTickets(): Promise<Result<Ticket[]>> {
  const user = await getCurrentUser();
  if (!user) {
    return { data: null, error: 'Please sign in again.' };
  }
  const { data, error } = await supabase
    .from('tickets')
    .select(TICKET_COLUMNS)
    .eq('user_id', user.id)
    .order('created_at', { ascending: false })
    .limit(PAGE_SIZE);
  if (error) return fail('listMyTickets', error);
  return { data: (data ?? []) as Ticket[], error: null };
}

export async function searchMyTickets(term: unknown): Promise<Result<Ticket[]>> {
  let q: string;
  try {
    q = sanitizeSearchTerm(term);
  } catch (e) {
    return { data: null, error: toUserMessage(e) };
  }
  if (!q) return { data: [], error: null };

  const { data, error } = await supabase.rpc('search_tickets', { q });
  if (error) return fail('searchMyTickets', error);
  return { data: (data ?? []) as Ticket[], error: null };
}

// Only validated content fields are sent. user_id is set by the database.
export async function createTicket(input: unknown): Promise<Result<null>> {
  let values: TicketInput;
  try {
    values = validateTicketInput(input);
  } catch (e) {
    return { data: null, error: toUserMessage(e) };
  }
  const { error } = await supabase.from('tickets').insert(values);
  if (error) return fail('createTicket', error);
  return { data: null, error: null };
}

export async function deleteTicket(id: unknown): Promise<Result<null>> {
  if (typeof id !== 'string' || !UUID_RE.test(id)) {
    return { data: null, error: 'That ticket could not be found.' };
  }
  const { error } = await supabase.rpc('delete_ticket', { ticket_id: id });
  if (error) return fail('deleteTicket', error);
  return { data: null, error: null };
}
