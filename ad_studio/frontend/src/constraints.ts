/**
 * Intention:
 *   Helpers shared by the constraint editor: labels for constraint types,
 *   a one-line human-readable rendering of a constraint, and parsing of
 *   form text into typed JSON values for a given argument kind.
 *
 * Implementation details:
 *   - numeric bounds (`min`, `max`) are kept as decimal strings (validated
 *     here), so the backend parses them exactly; numeric `value(s)` are
 *     sent as JSON numbers.
 *   - list inputs are comma-separated; empty items are dropped.
 *   - parse functions throw `Error` with a user-facing message.
 *
 * Usage tips:
 *   describeConstraint({ type: 'at_most', path: ['amount'], max: '50' })
 *   // "amount ≤ 50"
 *   parseScalar('12', 'integer')   // 12
 */

import type { ArgumentKind, Constraint, ConstraintType, PathStep, Scalar } from './api'

export const CONSTRAINT_LABELS: Record<ConstraintType, string> = {
  equals: 'equals',
  one_of: 'one of',
  at_most: 'at most',
  at_least: 'at least',
  between: 'between',
  date_range: 'date range',
  all_items_in: 'every item in',
  forbid: 'must not equal',
}

export function formatPath(path: PathStep[]): string {
  return path.map((step) => (typeof step === 'number' ? `[${step}]` : step)).join('.')
}

export function describeConstraint(constraint: Constraint): string {
  const name = formatPath(constraint.path)
  const optional = constraint.required === false ? ' (if present)' : ''
  const values = (constraint.values ?? []).map(String).join(', ')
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
  }
}

const DECIMAL_PATTERN = /^-?\d+(\.\d+)?$/

export function parseDecimal(text: string, label: string): string {
  const trimmed = text.trim()
  if (!DECIMAL_PATTERN.test(trimmed)) {
    throw new Error(`${label}: enter a decimal number, e.g. 12.5`)
  }
  return trimmed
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
  const itemList = text.split(',').map((item) => item.trim()).filter(Boolean)
  if (itemList.length === 0) {
    throw new Error('enter at least one value (comma-separated)')
  }
  return itemList.map((item) => parseScalar(item, kind))
}

export function parseDate(text: string, label: string): string | undefined {
  const trimmed = text.trim()
  if (!trimmed) {
    return undefined
  }
  // require an explicit timezone: the backend rejects naive datetimes
  if (!/(Z|[+-]\d{2}:\d{2})$/.test(trimmed) || Number.isNaN(Date.parse(trimmed))) {
    throw new Error(`${label}: enter an RFC 3339 date-time, e.g. 2026-01-01T00:00:00Z`)
  }
  return trimmed
}
