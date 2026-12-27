import { supabase, requireUser, AuthError } from './client';
import {
  ValidationError,
  validateId,
  validateSearchQuery,
  validateTicketInput,
} from './validation';

export interface QueryResult<T> {
  data: T | null;
  error: Error | null;
}

interface DbError {
  code?: string;
  message?: string;
}

// Map database and runtime errors to messages that are safe to show users.
// Raw Postgres messages, table names and SQL are logged only in development.
function toUserError(err: unknown): Error {
  if (err instanceof ValidationError || err instanceof AuthError) return err;

  const { code, message } = (err ?? {}) as DbError;
  if (code === 'P0001' && message === 'rate_limited') {
    return new Error("You're creating tickets too quickly. Please wait a few minutes and try again.");
  }
  if (code === 'P0002') return new Error('That ticket could not be found.');
  if (code === '42501') return new Error("You don't have permission to do that.");
  if (code === '23514' || code === '23502') return new Error('Please check your input and try again.');
  return new Error('Something went wrong. Please try again.');
}

async function run<T>(
  op: () => PromiseLike<{ data: T | null; error: DbError | null }>,
): Promise<QueryResult<T>> {
  try {
    const { data, error } = await op();
    if (error) {
      if (import.meta.env.DEV) console.debug('[db error]', error.code, error.message);
      return { data: null, error: toUserError(error) };
    }
    return { data, error: null };
  } catch (err) {
    if (import.meta.env.DEV) console.debug('[query error]', err);
    return { data: null, error: toUserError(err) };
  }
}

// Every function below requires a signed-in user. Row Level Security is the
// enforcement layer; these checks give clear errors and avoid unnecessary requests.

// My tickets
export const myTickets = () =>
  run(async () => {
    const user = await requireUser();
    return supabase.from('tickets').select('*').eq('user_id', user.id);
  });

export const newTicket = (input: unknown) =>
  run(async () => {
    const user = await requireUser();
    const clean = validateTicketInput(input); // whitelists fields, so user_id cannot be supplied
    return supabase.from('tickets').insert({ ...clean, user_id: user.id });
  });

// Search box on the My tickets page
export const searchTickets = (q: unknown) =>
  run(async () => {
    await requireUser();
    return supabase.rpc('search_tickets', { q: validateSearchQuery(q) });
  });

export const deleteTicket = (id: unknown) =>
  run(async () => {
    await requireUser();
    return supabase.rpc('delete_ticket', { ticket_id: validateId(id) });
  });
