import { supabase, requireUser, safeError } from './client';

type NewTicket = { subject: string; body?: string };

function validate(t: NewTicket): { subject: string; body: string | null } {
  const subject = String(t?.subject ?? '').trim();
  const body = t?.body == null ? null : String(t.body);
  if (subject.length < 1 || subject.length > 200) throw new Error('Subject must be 1-200 characters');
  if (body && body.length > 5000) throw new Error('Body must be at most 5000 characters');
  return { subject, body };
}

const isUuid = (s: string) => /^[0-9a-f-]{36}$/i.test(s);

// Wrap results so raw DB errors never reach the UI.
async function run<T extends { error: unknown }>(p: PromiseLike<T>): Promise<T> {
  const res = await p;
  if (res.error) {
    const msg = safeError(res.error);
    return { ...res, error: new Error(msg) };
  }
  return res;
}

// My tickets (RLS enforces ownership; the filter is defense in depth)
export const myTickets = async () => {
  const user = await requireUser();
  return run(supabase.from('tickets').select('id, subject, body, created_at').eq('user_id', user.id));
};

// user_id and email are set server-side by a trigger; client values are ignored.
export const newTicket = async (t: NewTicket) => run(supabase.from('tickets').insert(validate(t)));

// Search box on the My tickets page
export const searchTickets = async (q: string) =>
  run(supabase.rpc('search_tickets', { q: String(q ?? '').slice(0, 100) }));

export const deleteTicket = async (id: string) => {
  if (!isUuid(id)) throw new Error('Invalid ticket');
  return run(supabase.rpc('delete_ticket', { ticket_id: id }));
};
