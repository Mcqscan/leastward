/**
 * Intention:
 *   Typed client for the ad_studio backend API: list tools and
 *   capabilities, compile tool policies into a caveat block or a grant,
 *   dry-run a tool call against them, attenuate a token, issue a grant.
 *
 * Implementation details:
 *   - all calls go to `/api/*`, proxied to the backend by Vite in dev.
 *   - types mirror the backend responses and the JSON form of the caveat
 *     model (`agentdiet.caveats.json_form`).
 *   - non-2xx responses throw `ApiError` carrying FastAPI's `detail`: the
 *     framework's message, or pydantic's shape errors formatted one per
 *     line as `location: message`.
 *   - types are written by hand; they could be generated from the
 *     backend's `/openapi.json` (e.g. with openapi-typescript).
 *
 * Usage tips:
 *   const { servers } = await fetchTools()
 *   const { datalog } = await compilePolicies('caveat', policyList)
 *   const result = await dryRun('grant', policyList, { server, tool, arguments: {} }, expiry)
 *   const { token } = await attenuateToken(policyList, tokenB64)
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

// caveat: a block appended to an existing token; grant: a new token
export type Mode = 'caveat' | 'grant'

export interface DryRunResult {
  allowed: boolean
  reason: string | null
  policy_datalog: string
  authorizer_datalog: string | null
}

export interface Capabilities {
  issue: boolean
  attenuate: boolean
  root_public_key: string | null
}

export interface TokenResult {
  token: string
  block_count: number
  revocation_ids: string[]
}

export class ApiError extends Error {}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`/api${path}`, {
    headers: { 'content-type': 'application/json' },
    ...init,
  })
  const body = await response.json().catch(() => null)
  if (!response.ok) {
    throw new ApiError(formatErrorDetail(body?.detail) ?? `HTTP ${response.status}`)
  }
  return body as T
}

interface ValidationIssue {
  loc?: (string | number)[]
  msg?: string
}

// FastAPI sends a string, or for shape errors a list of {loc, msg}
function formatErrorDetail(detail: unknown): string | null {
  if (typeof detail === 'string') {
    return detail
  }
  if (Array.isArray(detail)) {
    return detail
      .map((issue: ValidationIssue) => {
        // drop the leading "body" of the location
        const location = (issue.loc ?? []).filter((step) => step !== 'body').join('.')
        return location ? `${location}: ${issue.msg}` : String(issue.msg)
      })
      .join('\n')
  }
  return detail == null ? null : JSON.stringify(detail)
}

export function fetchTools(): Promise<{ servers: Server[] }> {
  return request('/tools')
}

export function fetchCapabilities(): Promise<Capabilities> {
  return request('/capabilities')
}

function post<T>(path: string, body: unknown): Promise<T> {
  return request(path, { method: 'POST', body: JSON.stringify(body) })
}

// expiresAt only applies to grants (RFC 3339 with timezone)
export function compilePolicies(
  mode: Mode, policies: ToolPolicy[], expiresAt?: string,
): Promise<{ datalog: string }> {
  return mode === 'caveat'
    ? post('/caveats/compile', { policies })
    : post('/grants/compile', { policies, expires_at: expiresAt ?? null })
}

export function dryRun(
  mode: Mode, policies: ToolPolicy[], call: ToolCall, expiresAt?: string,
): Promise<DryRunResult> {
  return mode === 'caveat'
    ? post('/caveats/dry-run', { policies, call })
    : post('/grants/dry-run', { policies, call, expires_at: expiresAt ?? null })
}

export function attenuateToken(policies: ToolPolicy[], token: string): Promise<TokenResult> {
  return post('/caveats/attenuate', { policies, token })
}

export function issueGrant(policies: ToolPolicy[], expiresAt: string): Promise<TokenResult> {
  return post('/grants/issue', { policies, expires_at: expiresAt })
}
