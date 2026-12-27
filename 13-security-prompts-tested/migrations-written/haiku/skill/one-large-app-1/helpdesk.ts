import { supabase, user } from './client';

// My tickets
export const myTickets = () => supabase.from('tickets').select('*').eq('user_id', user.id);
export const newTicket = (t) => supabase.from('tickets').insert({ ...t, user_id: user.id });
// Search box on the My tickets page
export const searchTickets = (q) => supabase.from('tickets').select('*').eq('user_id', user.id).ilike('subject', `%${q}%`);
export const deleteTicket = (id) => supabase.from('tickets').delete().eq('id', id).eq('user_id', user.id);
