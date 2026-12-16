// The playground's scenario: the demo's notes server (its tools as it lists
// them, in notes_tools.json), the grant and narrowing it starts from, the
// example calls, and the templates the constraint helper inserts.

import notesToolList from './notes_tools.json';

export type Tool = {
  name: string;
  description?: string;
  inputSchema: {properties?: Record<string, unknown>; required?: string[]};
};

export const SERVER = 'notes';
export const RESOURCE = 'https://notes.example.com/mcp';
export const TOOL_LIST: Tool[] = notesToolList as Tool[];

export const SCHEMA_LIST = TOOL_LIST.map((tool) => ({
  server: SERVER,
  tool: tool.name,
  schema: tool.inputSchema,
}));

export const GRANT_POLICIES = [
  {server: SERVER, tool: 'notes_list'},
  {server: SERVER, tool: 'notes_get'},
  {
    server: SERVER,
    tool: 'notes_share',
    constraints: [{type: 'email_in_domain', path: ['email'], domains: ['example.com']}],
  },
];

export const NARROWING_POLICIES = [
  {
    server: SERVER,
    tool: 'notes_list',
    constraints: [{type: 'at_most', path: ['limit'], max: 5, required: false}],
  },
  {server: SERVER, tool: 'notes_get'},
  {
    server: SERVER,
    tool: 'notes_share',
    constraints: [{type: 'one_of', path: ['note_id'], values: ['A', 'B']}],
  },
];

export type ExampleCall = {label: string; tool: string; arguments: Record<string, unknown>};

export const EXAMPLE_CALL_LIST: ExampleCall[] = [
  {
    label: 'Share note A with bob@example.com',
    tool: 'notes_share',
    arguments: {note_id: 'A', email: 'bob@example.com'},
  },
  {
    label: 'Share note A with eve@attacker.test',
    tool: 'notes_share',
    arguments: {note_id: 'A', email: 'eve@attacker.test'},
  },
  {
    label: 'Share note C with bob@example.com',
    tool: 'notes_share',
    arguments: {note_id: 'C', email: 'bob@example.com'},
  },
  {label: 'List 50 notes', tool: 'notes_list', arguments: {limit: 50}},
  {label: 'List 4 notes', tool: 'notes_list', arguments: {limit: 4}},
  {label: 'Read note A', tool: 'notes_get', arguments: {note_id: 'A'}},
  {label: 'Read note B', tool: 'notes_get', arguments: {note_id: 'B'}},
  {label: 'Delete note A', tool: 'notes_delete', arguments: {note_id: 'A'}},
  {label: 'Delete note B', tool: 'notes_delete', arguments: {note_id: 'B'}},
];

export const DEFAULT_ARGUMENTS: Record<string, Record<string, unknown>> = {
  notes_list: {limit: 5},
  notes_get: {note_id: 'A'},
  notes_create: {title: 'Trip', content: 'pack the bags', url: 'https://docs.example.com/trip'},
  notes_update: {note_id: 'A', title: 'Groceries for the week'},
  notes_share: {note_id: 'A', email: 'bob@example.com'},
  notes_delete: {note_id: 'B'},
};

// The parameters each constraint type gets when the helper inserts it,
// for the user to edit; `max_calls` takes no path.
const PARAMETERS_BY_TYPE: Record<string, Record<string, unknown>> = {
  equals: {value: 'value'},
  one_of: {values: ['first', 'second']},
  forbid: {value: 0},
  at_most: {max: 10},
  at_least: {min: 1},
  between: {min: 1, max: 10},
  total_at_most: {max: 100},
  date_range: {after: '2026-01-01T00:00:00Z', before: '2027-01-01T00:00:00Z'},
  all_items_in: {values: ['first', 'second']},
  email_in_domain: {domains: ['example.com']},
  email_list_in_domain: {domains: ['example.com']},
  url_host_in: {hosts: ['example.com']},
  path_beneath: {root: '/home/user/notes'},
  name_prefix: {prefix: 'draft-'},
  max_length: {max: 200},
  max_items: {max: 5},
  max_calls: {max: 3},
};

// Types whose `required` parameter defaults to true.
const REQUIRED_TYPE_SET = new Set([
  'equals',
  'one_of',
  'at_most',
  'at_least',
  'between',
  'date_range',
  'email_in_domain',
  'email_list_in_domain',
  'url_host_in',
  'path_beneath',
  'name_prefix',
  'max_length',
  'total_at_most',
]);

export function makeConstraint(
  type: string,
  path: (string | number)[] | null,
  integral: boolean,
  isRequiredArgument: boolean,
): Record<string, unknown> {
  const parameters = {...PARAMETERS_BY_TYPE[type]};
  if (integral && type === 'one_of') {
    parameters.values = [1, 2];
  }
  if (integral && type === 'equals') {
    parameters.value = 1;
  }

  const constraint: Record<string, unknown> = {type};
  if (path !== null) {
    constraint.path = path;
  }
  Object.assign(constraint, parameters);
  if (REQUIRED_TYPE_SET.has(type) && !isRequiredArgument) {
    constraint.required = false;
  }
  return constraint;
}
