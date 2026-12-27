import { supabase, currentUserId } from './client';
import { guard } from './errors';

// Payslip page: RLS returns only the signed-in employee's own row, or any row for HR (app_metadata role 'hr').
export const mySalary = () => guard(() => supabase.rpc('get_salary', { emp: currentUserId() }));
export const mySalaryRow = () => guard(() => supabase.from('salaries').select('*').eq('employee_id', currentUserId()));
// Staff directory (employees only, enforced by RLS)
export const directory = () => guard(() => supabase.from('employees').select('*'));
// HR page
export const allSalaries = () => guard(() => supabase.from('salaries').select('*, employees(full_name)'));
