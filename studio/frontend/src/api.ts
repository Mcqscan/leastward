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
 *   - POSTs send the session's CSRF token (from the GET answer) in
 *     `X-CSRF-Token`, with a JSON body; the browser adds `Origin`.
 *   - types mirror the issuer's responses and the JSON form of the caveat
 *     model (`agentdiet.caveats.json_form`). Policies keep their `server`,
 *     which the issuer checks against the request's server.
 *   - non-2xx responses throw `ApiError` with the issuer's `detail` and the
 *     HTTP status.
 *
 * Usage tips:
 *   const requestId = getRequestId()
 *   const consent = await fetchConsentRequest(requestId)
 *   const { datalog } = await compilePolicies(consent, policyList)
 *   const { redirect_uri } = await approve(consent, policyList, 3600)
 *   window.location.assign(redirect_uri)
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
  tool: string
  arguments: Record<string, unknown>
}

export interface DryRunResult {
  allowed: boolean
  reason: string | null
  policy_datalog: string
  authorizer_datalog: string | null
}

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

export function compilePolicies(
  consent: ConsentRequest, policies: ToolPolicy[],
): Promise<{ datalog: string }> {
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
