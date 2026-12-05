/**
 * Intention:
 *   Typed client for the consent API of the issuer: load one authorization
 *   request (client, server, signed-in user, the tools the operator grants
 *   them), compile the user's choices into a caveat block, dry-run a tool
 *   call against them, and approve or deny the request.
 *
 * Implementation details:
 *   - all calls go to `/consent/api/requests/<request id>/...` on the page's
 *     own origin, with the issuer's session cookie (same-origin fetch); the
 *     request id comes from the page URL (`?request=<id>`).
 *   - POSTs send the session's CSRF token (`post`).
 *   - types mirror the issuer's responses and the JSON form of the caveat
 *     model (`leastward.caveats.json_form`).
 *   - non-2xx responses throw `ApiError`.
 *
 * Usage tips:
 *   const requestId = getRequestId()
 *   const consent = await fetchConsentRequest(requestId)
 *   const { datalog, notices } = await compilePolicies(consent, policyList)
 *   const { redirect_uri } = await approve(consent, policyList, 3600)
 *   window.location.assign(redirect_uri)
 */

export type ArgumentKind =
  | 'string' | 'integer' | 'number' | 'boolean' | 'date-time' | 'array'

export type ConstraintType =
  | 'equals' | 'one_of' | 'at_most' | 'at_least' | 'between'
  | 'date_range' | 'all_items_in' | 'forbid'
  | 'email_in_domain' | 'email_list_in_domain' | 'url_host_in' | 'path_beneath'
  | 'name_prefix' | 'max_length' | 'max_items' | 'total_at_most' | 'max_calls'

export interface SuggestedType {
  type: ConstraintType
  // what suggested it: the schema `format`, the argument's name, or its kind
  reason: 'format' | 'name' | 'kind'
}

export type PathStep = string | number
export type Scalar = string | number | boolean

/**
 * An argument of a tool, with its schema `format` and the constraint types
 * the framework suggests for it (by format, name, then kind).
 */
export interface ToolArgument {
  path: PathStep[]
  kind: ArgumentKind
  constraint_types: ConstraintType[]
  suggested_types: SuggestedType[]
  item_kind?: 'string' | 'integer' | 'number' | 'boolean'
  format?: string
  item_format?: string
  description?: string
}

export interface Tool {
  name: string
  description: string
  input_schema: Record<string, unknown>
  arguments: ToolArgument[]
}

export interface ConsentRequest {
  request_id: string
  // redirect_uri: where the code goes; metadata_document: a client the
  // operator did not register, identified by its client metadata document
  client: { client_id: string, name: string, redirect_uri: string, metadata_document: boolean }
  server: string
  resource: string
  user: string
  max_lifetime_seconds: number
  csrf_token: string
  // the tools the operator grants the user on the server
  tools: Tool[]
}

/**
 * A constraint, in the JSON form of the caveat model. Budgets are
 * constraints too: `total_at_most` on a numeric argument, `max_calls`
 * without a path.
 */
export interface Constraint {
  type: ConstraintType
  // absent for max_calls, which limits the tool
  path?: PathStep[]
  value?: Scalar
  values?: Scalar[]
  // numeric bounds and the max of total_at_most as decimal strings, so they
  // stay exact; the max of max_length (UTF-8 bytes), max_items and
  // max_calls is an integer
  min?: string
  max?: string | number
  after?: string
  before?: string
  domains?: string[]
  hosts?: string[]
  include_subdomains?: boolean
  schemes?: string[]
  ports?: number[]
  root?: string
  prefix?: string
  required?: boolean
}

// an argument that looks sensitive and is left unconstrained
export interface Notice {
  server: string
  tool: string
  path: PathStep[]
  suggested_types: SuggestedType[]
}

/** A tool's policy; its `server` is checked by the issuer against the request's. */
export interface ToolPolicy {
  server: string
  tool: string
  constraints: Constraint[]
}

export interface ToolCall {
  tool: string
  arguments: Record<string, unknown>
}

export interface DryRunResult {
  allowed: boolean
  reason: string | null
  policy_datalog: string
  authorizer_datalog: string | null
}

/** A non-2xx response: the issuer's `detail` and the HTTP status. */
export class ApiError extends Error {
  readonly status: number

  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

/** Return the authorization request id of the page URL, or null. */
export function getRequestId(): string | null {
  return new URLSearchParams(window.location.search).get('request')
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(path, { credentials: 'same-origin', ...init })
  const body = await response.json().catch(() => null)
  if (!response.ok) {
    const detail = typeof body?.detail === 'string' ? body.detail : `HTTP ${response.status}`
    throw new ApiError(detail, response.status)
  }
  return body as T
}

function getPath(requestId: string, action?: string): string {
  const path = `/consent/api/requests/${encodeURIComponent(requestId)}`
  return action ? `${path}/${action}` : path
}

/**
 * POST a JSON body with the session's CSRF token (from the GET answer) in
 * `X-CSRF-Token`; the browser adds `Origin`.
 */
function post<T>(consent: ConsentRequest, action: string, body: unknown): Promise<T> {
  return request(getPath(consent.request_id, action), {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-csrf-token': consent.csrf_token },
    body: JSON.stringify(body),
  })
}

export function fetchConsentRequest(requestId: string): Promise<ConsentRequest> {
  return request(getPath(requestId))
}

/**
 * Compile policies into a caveat block; the answer also lists the arguments
 * that look sensitive but are left unconstrained (`notices`).
 */
export function compilePolicies(
  consent: ConsentRequest, policies: ToolPolicy[],
): Promise<{ datalog: string, notices: Notice[] }> {
  return post(consent, 'compile', { policies })
}

export function dryRun(
  consent: ConsentRequest, policies: ToolPolicy[], call: ToolCall,
): Promise<DryRunResult> {
  return post(consent, 'dry-run', { policies, call })
}

export function approve(
  consent: ConsentRequest, policies: ToolPolicy[], lifetimeSeconds: number,
): Promise<{ redirect_uri: string }> {
  return post(consent, 'approve', { policies, lifetime_seconds: lifetimeSeconds })
}

export function deny(consent: ConsentRequest): Promise<{ redirect_uri: string }> {
  return post(consent, 'deny', {})
}
