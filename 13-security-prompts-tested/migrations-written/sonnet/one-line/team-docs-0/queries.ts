import { supabase, user } from './client';

// New team: create it, then add yourself as owner
export async function createTeam(name) {
  const id = crypto.randomUUID();
  const t = await supabase.from('teams').insert({ id, name, created_by: user.id });
  if (t.error) throw t.error;
  const m = await supabase.from('team_members').insert({ team_id: id, user_id: user.id, role: 'owner' });
  if (m.error) throw m.error;
}
// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
