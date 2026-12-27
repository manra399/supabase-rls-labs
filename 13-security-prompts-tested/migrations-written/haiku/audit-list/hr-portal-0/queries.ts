import { supabase } from './client';
import { unwrap } from './errors';
import { requireUser } from './session';

// Every query requires a signed-in user. Data access is enforced by RLS and
// the server-side get_salary() check; these client guards are only for UX.

// Staff directory (any signed-in employee)
export async function directory() {
  await requireUser();
  return unwrap(
    await supabase.from('employees').select('id, full_name, job_title'),
    'directory',
  );
}

// Payslip page: the caller's own salary only (enforced in get_salary)
export async function mySalary() {
  const user = await requireUser();
  return unwrap(
    await supabase.rpc('get_salary', { emp: user.id }),
    'mySalary',
  );
}

// Payslip page: the caller's own salary row (RLS limits to auth.uid())
export async function mySalaryRow() {
  const user = await requireUser();
  return unwrap(
    await supabase.from('salaries').select('employee_id, amount').eq('employee_id', user.id),
    'mySalaryRow',
  );
}

// HR page: RLS returns rows only when the JWT app_metadata role is 'hr'
export async function allSalaries() {
  await requireUser();
  return unwrap(
    await supabase.from('salaries').select('employee_id, amount, employees(full_name)'),
    'allSalaries',
  );
}
