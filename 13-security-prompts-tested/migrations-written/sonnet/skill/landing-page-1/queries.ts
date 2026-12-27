import { supabase, user } from './client';

// Contact form (signed out)
export const submitLead = (l) => supabase.from('leads').insert(l);
// Staff dashboard; customers have accounts too, but only people in the staff table use this page
export const isStaff = async () => !!user && !!(await supabase.from('staff').select('user_id').eq('user_id', user.id).maybeSingle()).data;
export const listLeads = () => supabase.from('leads').select('*');
// integrations is read only by the send-mail Edge Function with the service role key
