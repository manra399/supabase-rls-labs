import { supabase, user } from './client';
import { clean, guarded, required } from './validation';

// New team: create it, then add yourself as owner (RLS only lets a team's creator do this)
export async function createTeam(name) {
  const id = crypto.randomUUID();
  const t = await guarded(supabase.from('teams').insert({ id, name: required(clean(name, 100), 'Team name'), created_by: user.id }));
  if (t.error) return t;
  return guarded(supabase.from('team_members').insert({ team_id: id, user_id: user.id, role: 'owner' }));
}
// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
