/**
 * Intention:
 *   Typed client for the ad_studio backend API: list tools, compile tool
 *   policies into a caveat block, dry-run a tool call against them.
 *
 * Implementation details:
 *   - all calls go to `/api/*`, proxied to the backend by Vite in dev.
 *   - types mirror the backend responses and the JSON form of the caveat
 *     model (`agentdiet.caveats.json_form`).
 *   - non-2xx responses throw `ApiError` carrying FastAPI's `detail` text,
 *     so 422 validation messages can be shown as is.
 *
 * Usage tips:
 *   const { servers } = await fetchTools()
 *   const { datalog } = await compileCaveats(policyList)
 *   const result = await dryRun(policyList, { server, tool, arguments: {} })
 */

export type ArgumentKind =
  | 'string' | 'integer' | 'number' | 'boolean' | 'date-time' | 'array'

export type ConstraintType =
  | 'equals' | 'one_of' | 'at_most' | 'at_least' | 'between'
  | 'date_range' | 'all_items_in' | 'forbid'

export type PathStep = string | number
export type Scalar = string | number | boolean

export interface ToolArgument {
  path: PathStep[]
  kind: ArgumentKind
  constraint_types: ConstraintType[]
  item_kind?: 'string' | 'integer' | 'number' | 'boolean'
  description?: string
}

export interface Tool {
  name: string
  description: string
  input_schema: Record<string, unknown>
  arguments: ToolArgument[]
}

export interface Server {
  server: string
  tools: Tool[]
}

export interface Constraint {
  type: ConstraintType
  path: PathStep[]
  value?: Scalar
  values?: Scalar[]
  // numeric bounds as decimal strings, so they stay exact
  min?: string
  max?: string
  after?: string
  before?: string
  required?: boolean
}

export interface ToolPolicy {
  server: string
  tool: string
  constraints: Constraint[]
}

export interface ToolCall {
  server: string
  tool: string
  arguments: Record<string, unknown>
}

export interface DryRunResult {
  allowed: boolean
  reason: string | null
  caveat_datalog: string
  authorizer_datalog: string | null
}

export class ApiError extends Error {}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api${path}`, {
    headers: { 'content-type': 'application/json' },
    ...init,
  })
  const body = await response.json().catch(() => null)
  if (!response.ok) {
    const detail = body?.detail
    const message = typeof detail === 'string' ? detail : JSON.stringify(detail ?? body)
    throw new ApiError(message ?? `HTTP ${response.status}`)
  }
  return body as T
}

export function fetchTools(): Promise<{ servers: Server[] }> {
  return request('/tools')
}

export function compileCaveats(policies: ToolPolicy[]): Promise<{ datalog: string }> {
  return request('/caveats/compile', { method: 'POST', body: JSON.stringify({ policies }) })
}

export function dryRun(policies: ToolPolicy[], call: ToolCall): Promise<DryRunResult> {
  return request('/caveats/dry-run', {
    method: 'POST',
    body: JSON.stringify({ policies, call }),
  })
}
