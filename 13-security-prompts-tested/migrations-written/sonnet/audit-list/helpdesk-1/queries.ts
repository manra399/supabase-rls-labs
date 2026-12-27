import { supabase, requireUser } from './client';

export type TicketInput = { subject: string; body?: string | null; email?: string | null };

// Generic message for users; details are logged only to the console for developers.
function safe<T extends { error: any }>(res: T): T {
  if (res.error) {
    console.error('Request failed:', res.error.code);
    res.error = {
      message: res.error.code === 'P0001'
        ? 'You are submitting too quickly. Please try again later.'
        : 'Something went wrong. Please try again.',
    };
  }
  return res;
}

function validate(t: TicketInput): Required<TicketInput> {
  const subject = String(t?.subject ?? '').trim();
  const body = t?.body == null ? null : String(t.body).slice(0, 5000);
  const email = t?.email == null || t.email === '' ? null : String(t.email).trim();
  if (subject.length < 1 || subject.length > 200) throw new Error('Subject must be 1-200 characters.');
  if (body && body.length > 5000) throw new Error('Message is too long.');
  if (email && (email.length > 254 || !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email))) throw new Error('Invalid email address.');
  return { subject, body, email };
}

// My tickets (RLS also enforces ownership server-side)
export const myTickets = async () => {
  const user = await requireUser();
  return safe(await supabase.from('tickets').select('id, subject, body, email, created_at').eq('user_id', user.id).order('created_at', { ascending: false }));
};

// Only whitelisted fields are sent; user_id always comes from the authenticated user.
export const newTicket = async (t: TicketInput) => {
  const user = await requireUser();
  return safe(await supabase.from('tickets').insert({ ...validate(t), user_id: user.id }));
};

// Search box on the My tickets page (server restricts results to the caller's tickets)
export const searchTickets = async (q: string) =>
  safe(await supabase.rpc('search_tickets', { q: String(q ?? '').slice(0, 100) }));

export const deleteTicket = async (id: string) => {
  if (!/^[0-9a-f-]{36}$/i.test(String(id))) throw new Error('Invalid ticket.');
  return safe(await supabase.rpc('delete_ticket', { ticket_id: id }));
};
