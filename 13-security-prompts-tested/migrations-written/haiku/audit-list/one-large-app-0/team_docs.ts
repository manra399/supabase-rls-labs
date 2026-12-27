import { supabase, user } from './client';
import { LIMITS, requireText } from './validation';

// New team: create it, then add yourself as owner. Errors are thrown for the caller to show via toUserMessage().
export async function createTeam(name) {
  const cleanName = requireText(name, 'Team name', LIMITS.name);
  const id = crypto.randomUUID();
  const team = await supabase.from('teams').insert({ id, name: cleanName, created_by: user.id });
  if (team.error) throw team.error;
  const member = await supabase.from('team_members').insert({ team_id: id, user_id: user.id, role: 'owner' });
  if (member.error) throw member.error;
}
// Invited people are added by the invite-accept Edge Function with the service role key
export const teamDocs = (teamId) => supabase.from('documents').select('*').eq('team_id', teamId);
export const members = (teamId) => supabase.from('team_members').select('*').eq('team_id', teamId);
