/**
 * Intention:
 *   Helpers shared by the constraint editor: labels and one-line help for
 *   constraint types, a one-line human-readable rendering of a constraint,
 *   the order in which types are offered (suggested first), and parsing of
 *   form text into typed JSON values for a given argument kind.
 *
 * Implementation details:
 *   - numeric bounds (`min`, `max`, the `max` of `total_at_most`) are kept
 *     as decimal strings (validated here), so the issuer parses them
 *     exactly; numeric `value(s)` and the `max` of `max_length` /
 *     `max_items` / `max_calls` are sent as JSON numbers.
 *   - budgets: `total_at_most` is offered on numeric arguments like any
 *     constraint; `max_calls` has no path and is offered by the tool card
 *     (`MAX_CALLS_HELP`).
 *   - list inputs are comma-separated; empty items are dropped.
 *   - domains, hosts, roots and prefixes are only checked for their shape
 *     here (ASCII domains, absolute roots); the issuer validates them
 *     fully and its message is shown in place of the preview.
 *   - parse functions throw `Error` with a user-facing message.
 *
 * Usage tips:
 *   describeConstraint({ type: 'at_most', path: ['amount'], max: '50' })
 *   // "amount ≤ 50"
 *   parseScalar('12', 'integer')   // 12
 *   getOfferedTypeList(argument)   // suggested types first
 */

import type {
  ArgumentKind, Constraint, ConstraintType, PathStep, Scalar, SuggestedType, ToolArgument,
} from './api'

export const CONSTRAINT_LABELS: Record<ConstraintType, string> = {
  equals: 'equals',
  one_of: 'one of',
  at_most: 'at most',
  at_least: 'at least',
  between: 'between',
  date_range: 'date range',
  all_items_in: 'every item in',
  forbid: 'must not equal',
  email_in_domain: 'email address in domains',
  email_list_in_domain: 'comma-separated addresses in domains',
  url_host_in: 'URL on hosts',
  path_beneath: 'file path under a directory',
  name_prefix: 'name starting with',
  max_length: 'at most N bytes long',
  max_items: 'at most N items',
  total_at_most: 'total over calls at most',
  max_calls: 'at most N calls',
}

/**
 * One line of help per typed string constraint and budget: what it accepts
 * and refuses, in plain words, from the core's constraint model
 * (`leastward.caveats.models`); `path_beneath` also states its precondition
 * on the server.
 */
export const CONSTRAINT_HELP: Partial<Record<ConstraintType, string>> = {
  email_in_domain: 'One bare address (name@domain) per value, or per item of a list. '
    + 'Refuses display names ("Bob <b@foo.com>"), several addresses in one value and '
    + 'look-alike domains (foo.com.evil.com).',
  email_list_in_domain: 'Addresses separated by a comma and at most one space '
    + '("a@foo.com, b@foo.com"), for tools taking several recipients in one value.',
  url_host_in: 'scheme://host[:port]/…, on one of the hosts. Refuses user info '
    + '(https://foo.com@evil.com), IP addresses and other hosts.',
  path_beneath: 'The directory itself or an absolute path under it, without "." or ".." '
    + 'segments, "//" or a trailing slash. Protects only if the server does not follow '
    + 'symlinks out of the directory: check with your administrator.',
  name_prefix: 'The prefix, then letters, digits, ".", "_", "/" and "-" (e.g. agent/fix-1 '
    + 'for agent/). Refuses "..", "//" and a ".lock" suffix.',
  max_length: 'Counted in UTF-8 bytes: an accented letter counts 2, most emoji 4.',
  max_items: 'A longer list is refused; an absent list passes.',
  total_at_most: 'The sum of this argument over all calls with this token; a call that '
    + 'would pass it is refused. An absent argument counts 0. Counted by the server: '
    + 'one that keeps no budget ledger refuses the tool.',
}

export const MAX_CALLS_HELP = 'Counted over all calls with this token; later calls are '
  + 'refused. Counted by the server: one that keeps no budget ledger refuses the tool.'

const SUGGESTION_REASON_LABELS: Record<SuggestedType['reason'], string> = {
  format: 'from its format',
  name: 'from its name',
  kind: 'for its type',
}

export function formatPath(path: PathStep[]): string {
  return path.map((step) => (typeof step === 'number' ? `[${step}]` : step)).join('.')
}

/** Return the types offered for an argument: suggested first, then the others. */
export function getOfferedTypeList(argument: ToolArgument): ConstraintType[] {
  const suggestedList = argument.suggested_types
    .map((suggestion) => suggestion.type)
    .filter((type) => argument.constraint_types.includes(type))
  const otherList = argument.constraint_types.filter((type) => !suggestedList.includes(type))
  return [...suggestedList, ...otherList]
}

/** Return the label of a type in the type list, marked when suggested. */
export function getTypeOptionLabel(argument: ToolArgument, type: ConstraintType): string {
  const suggestion = argument.suggested_types.find((item) => item.type === type)
  if (!suggestion) {
    return CONSTRAINT_LABELS[type]
  }
  return `${CONSTRAINT_LABELS[type]} (suggested ${SUGGESTION_REASON_LABELS[suggestion.reason]})`
}

/** Return what a notice's argument looks like, from its suggested types. */
export function describeSensitiveKind(suggestedList: SuggestedType[]): string {
  const type = suggestedList[0]?.type
  if (type === 'email_in_domain' || type === 'email_list_in_domain') {
    return 'a recipient'
  }
  if (type === 'url_host_in') {
    return 'a URL'
  }
  if (type === 'path_beneath') {
    return 'a file path'
  }
  if (type === 'name_prefix') {
    return 'a branch or a resource name'
  }
  return 'sensitive'
}

export function describeConstraint(constraint: Constraint): string {
  const name = formatPath(constraint.path ?? [])
  const optional = constraint.required === false ? ' (if present)' : ''
  const values = (constraint.values ?? []).map(String).join(', ')
  const subdomains = constraint.include_subdomains ? ' and subdomains' : ''
  switch (constraint.type) {
    case 'equals':
      return `${name} = ${String(constraint.value)}${optional}`
    case 'one_of':
      return `${name} ∈ {${values}}${optional}`
    case 'at_most':
      return `${name} ≤ ${constraint.max}${optional}`
    case 'at_least':
      return `${name} ≥ ${constraint.min}${optional}`
    case 'between':
      return `${constraint.min} ≤ ${name} ≤ ${constraint.max}${optional}`
    case 'date_range':
      return `${constraint.after ?? '…'} ≤ ${name} ≤ ${constraint.before ?? '…'}${optional}`
    case 'all_items_in':
      return `every ${name} item ∈ {${values}}`
    case 'forbid':
      return `${name} ≠ ${String(constraint.value)}`
    case 'email_in_domain':
      return `${name}: address in ${constraint.domains?.join(', ')}${subdomains}${optional}`
    case 'email_list_in_domain':
      return `${name}: addresses in ${constraint.domains?.join(', ')}${subdomains}${optional}`
    case 'url_host_in': {
      const ports = constraint.ports ? `, port ${constraint.ports.join(', ')}` : ''
      return `${name}: ${(constraint.schemes ?? ['https']).join('/')} URL on `
        + `${constraint.hosts?.join(', ')}${subdomains}${ports}${optional}`
    }
    case 'path_beneath':
      return `${name}: path under ${constraint.root}${optional}`
    case 'name_prefix':
      return `${name}: starts with ${constraint.prefix}${optional}`
    case 'max_length':
      return `${name}: at most ${constraint.max} bytes${optional}`
    case 'max_items':
      return `${name}: at most ${constraint.max} items`
    case 'total_at_most':
      return `${name}: total over calls ≤ ${constraint.max}${optional}`
    case 'max_calls':
      return `at most ${constraint.max} call${constraint.max === 1 ? '' : 's'}`
  }
}

const DECIMAL_PATTERN = /^-?\d+(\.\d+)?$/
const COUNT_PATTERN = /^\d+$/
const SCHEME_PATTERN = /^[A-Za-z][A-Za-z0-9+.-]*$/

export function parseDecimal(text: string, label: string): string {
  const trimmed = text.trim()
  if (!DECIMAL_PATTERN.test(trimmed)) {
    throw new Error(`${label}: enter a decimal number, e.g. 12.5`)
  }
  return trimmed
}

export function parseCount(text: string, label: string): number {
  const trimmed = text.trim()
  if (!COUNT_PATTERN.test(trimmed)) {
    throw new Error(`${label}: enter a whole number, e.g. 10`)
  }
  return Number(trimmed)
}

export function parseScalar(text: string, kind: ArgumentKind): Scalar {
  const trimmed = text.trim()
  if (kind === 'integer' || kind === 'number') {
    if (!DECIMAL_PATTERN.test(trimmed)) {
      throw new Error(`"${trimmed}" is not a number`)
    }
    if (kind === 'integer' && trimmed.includes('.')) {
      throw new Error(`"${trimmed}" is not an integer`)
    }
    return Number(trimmed)
  }
  if (kind === 'boolean') {
    if (trimmed !== 'true' && trimmed !== 'false') {
      throw new Error('enter true or false')
    }
    return trimmed === 'true'
  }
  if (!trimmed) {
    throw new Error('enter a value')
  }
  return trimmed
}

export function parseScalarList(text: string, kind: ArgumentKind): Scalar[] {
  const itemList = splitList(text)
  if (itemList.length === 0) {
    throw new Error('enter at least one value (comma-separated)')
  }
  return itemList.map((item) => parseScalar(item, kind))
}

export function parseDomainList(text: string, label: string): string[] {
  const itemList = splitList(text)
  if (itemList.length === 0) {
    throw new Error(`${label}: enter at least one domain, e.g. example.com`)
  }
  for (const item of itemList) {
    // eslint-disable-next-line no-control-regex
    if (!/^[\x00-\x7f]+$/.test(item)) {
      throw new Error(`${label}: "${item}" is not ASCII; write international domains `
        + 'in their xn-- form')
    }
  }
  return itemList
}

export function parseSchemeList(text: string): string[] {
  const itemList = splitList(text)
  if (itemList.length === 0) {
    throw new Error('schemes: enter at least one, e.g. https')
  }
  for (const item of itemList) {
    if (!SCHEME_PATTERN.test(item)) {
      throw new Error(`schemes: "${item}" is not a URL scheme`)
    }
  }
  return itemList
}

export function parsePortList(text: string): number[] | undefined {
  const itemList = splitList(text)
  if (itemList.length === 0) {
    return undefined
  }
  return itemList.map((item) => {
    const port = Number(item)
    if (!COUNT_PATTERN.test(item) || port < 1 || port > 65535) {
      throw new Error(`ports: "${item}" is not a port (1 to 65535)`)
    }
    return port
  })
}

export function parseRoot(text: string): string {
  const trimmed = text.trim()
  if (!trimmed.startsWith('/')) {
    throw new Error('directory: enter an absolute path, e.g. /data/projects')
  }
  return trimmed
}

export function parsePrefix(text: string): string {
  const trimmed = text.trim()
  if (!trimmed) {
    throw new Error('prefix: enter a prefix, e.g. agent/')
  }
  return trimmed
}

export function parseDate(text: string, label: string): string | undefined {
  const trimmed = text.trim()
  if (!trimmed) {
    return undefined
  }
  // require an explicit timezone: the issuer rejects naive datetimes
  if (!/(Z|[+-]\d{2}:\d{2})$/.test(trimmed) || Number.isNaN(Date.parse(trimmed))) {
    throw new Error(`${label}: enter an RFC 3339 date-time, e.g. 2026-01-01T00:00:00Z`)
  }
  return trimmed
}

function splitList(text: string): string[] {
  return text.split(',').map((item) => item.trim()).filter(Boolean)
}
