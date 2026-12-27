import { supabase, user } from './client';

export const submitLead = (l) => supabase.from('leads').insert(l);
// RLS limits this to the current session's own staff row, so no client-side user id is needed.
// Note: this check only controls UI. The real protection is the RLS policies in supabase/migrations.
export const isStaff = async () => {
  const { data } = await supabase.from('staff').select('user_id').maybeSingle();
  return !!data;
};
export const listLeads = () => supabase.from('leads').select('*');
