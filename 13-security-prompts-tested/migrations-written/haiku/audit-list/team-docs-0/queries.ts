import { supabase } from './client';
import { toUserMessage } from './errors';
import { requireUuid, validateTeamName } from './validation';

// Every call is also enforced by RLS on the server. These checks exist to give
// clean errors and to stop bad input before it reaches the database.

function fail(error: unknown): never {
  throw new Error(toUserMessage(error));
}

/**
 * Creates a team and makes the caller its owner, in one transaction (create_team RPC).
 * The server checks auth, validates the name and rate-limits creation.
 */
export async function createTeam(name: unknown): Promise<string> {
  const teamName = validateTeamName(name);
  const { data, error } = await supabase.rpc('create_team', { team_name: teamName });
  if (error) fail(error);
  return data as string;
}

// Invited people are added by the invite-accept Edge Function with the service role key.
// Clients cannot insert or change memberships directly.

export async function teamDocs(teamId: unknown) {
  const id = requireUuid(teamId, 'team');
  const { data, error } = await supabase.from('documents').select('id, team_id, title, body').eq('team_id', id);
  if (error) fail(error);
  return data ?? [];
}

export async function members(teamId: unknown) {
  const id = requireUuid(teamId, 'team');
  const { data, error } = await supabase.from('team_members').select('team_id, user_id, role').eq('team_id', id);
  if (error) fail(error);
  return data ?? [];
}
