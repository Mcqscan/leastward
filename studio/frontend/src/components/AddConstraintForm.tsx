/**
 * Intention:
 *   Form that adds one constraint to a tool policy: pick an argument of the
 *   tool, a constraint type offered for that argument's kind, fill in the
 *   value(s), and choose whether the argument is required.
 *
 * Implementation details:
 *   - arguments and their allowed constraint types come from the issuer
 *     (`Tool.arguments`), so the form never offers a constraint the
 *     compiler would reject for the argument's type.
 *   - inputs are plain text, parsed with the helpers of `constraints.ts`;
 *     parse errors are shown inline and nothing is added.
 *   - `required` defaults to true (a missing argument denies); it is not
 *     offered for `all_items_in` and `forbid`, which pass when absent.
 *   - pending values: whether a value input is filled but not added is
 *     reported through `onPendingChange(tool name, bool)`, and reset to
 *     false when the form unmounts, so the parent can refuse to approve
 *     while a constraint the user typed is not in the policy. The callback
 *     must keep its identity across renders (`useCallback`).
 *
 * Usage tips:
 *   <AddConstraintForm tool={tool} onAdd={...} onPendingChange={...} />
 */

import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import type { Constraint, ConstraintType, Tool } from '../api'
import {
  CONSTRAINT_LABELS, formatPath, parseDate, parseDecimal, parseScalar, parseScalarList,
} from '../constraints'

interface Props {
  tool: Tool
  onAdd: (constraint: Constraint) => void
  onPendingChange: (toolName: string, isPending: boolean) => void
}

export function AddConstraintForm({ tool, onAdd, onPendingChange }: Props) {
  const [argumentIndex, setArgumentIndex] = useState(0)
  const [type, setType] = useState<ConstraintType>(
    tool.arguments[0]?.constraint_types[0] ?? 'equals',
  )
  const [valueText, setValueText] = useState('')
  const [minText, setMinText] = useState('')
  const [maxText, setMaxText] = useState('')
  const [required, setRequired] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const isPending = [valueText, minText, maxText].some((text) => text.trim() !== '')
  useEffect(() => {
    onPendingChange(tool.name, isPending)
    return () => onPendingChange(tool.name, false)
  }, [tool.name, isPending, onPendingChange])

  if (tool.arguments.length === 0) {
    return <p className="muted">This tool has no arguments to constrain.</p>
  }
  const argument = tool.arguments[argumentIndex]

  function selectArgument(index: number) {
    setArgumentIndex(index)
    setType(tool.arguments[index].constraint_types[0])
    setError(null)
  }

  function buildConstraint(): Constraint {
    const base = { type, path: argument.path }
    const withRequired = { ...base, required }
    switch (type) {
      case 'equals':
        return { ...withRequired, value: parseScalar(valueText, argument.kind) }
      case 'forbid':
        return { ...base, value: parseScalar(valueText, argument.kind) }
      case 'one_of':
        return { ...withRequired, values: parseScalarList(valueText, argument.kind) }
      case 'all_items_in':
        return { ...base, values: parseScalarList(valueText, argument.item_kind ?? 'string') }
      case 'at_most':
        return { ...withRequired, max: parseDecimal(maxText, 'max') }
      case 'at_least':
        return { ...withRequired, min: parseDecimal(minText, 'min') }
      case 'between':
        return {
          ...withRequired,
          min: parseDecimal(minText, 'min'),
          max: parseDecimal(maxText, 'max'),
        }
      case 'date_range': {
        const after = parseDate(minText, 'after')
        const before = parseDate(maxText, 'before')
        if (!after && !before) {
          throw new Error('enter at least one of after / before')
        }
        return { ...withRequired, after, before }
      }
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    try {
      onAdd(buildConstraint())
      setValueText('')
      setMinText('')
      setMaxText('')
      setError(null)
    } catch (caught) {
      setError((caught as Error).message)
    }
  }

  const isList = type === 'one_of' || type === 'all_items_in'
  const hasValue = type === 'equals' || type === 'forbid' || isList
  const hasMin = type === 'at_least' || type === 'between' || type === 'date_range'
  const hasMax = type === 'at_most' || type === 'between' || type === 'date_range'
  const isDate = type === 'date_range'
  const hasRequired = type !== 'all_items_in' && type !== 'forbid'

  return (
    <form className="add-constraint" onSubmit={submit}>
      <div className="row">
        <select
          value={argumentIndex}
          onChange={(event) => selectArgument(Number(event.target.value))}
          aria-label="argument"
        >
          {tool.arguments.map((item, index) => (
            <option key={formatPath(item.path)} value={index}>
              {formatPath(item.path)} ({item.kind}{item.item_kind ? ` of ${item.item_kind}` : ''})
            </option>
          ))}
        </select>
        <select
          value={type}
          onChange={(event) => setType(event.target.value as ConstraintType)}
          aria-label="constraint type"
        >
          {argument.constraint_types.map((item) => (
            <option key={item} value={item}>{CONSTRAINT_LABELS[item]}</option>
          ))}
        </select>
      </div>
      {argument.description && <p className="muted">{argument.description}</p>}
      <div className="row">
        {hasValue && (
          <input
            value={valueText}
            onChange={(event) => setValueText(event.target.value)}
            placeholder={isList ? 'values, comma-separated' : 'value'}
          />
        )}
        {hasMin && (
          <input
            value={minText}
            onChange={(event) => setMinText(event.target.value)}
            placeholder={isDate ? 'after, e.g. 2026-01-01T00:00:00Z' : 'min'}
          />
        )}
        {hasMax && (
          <input
            value={maxText}
            onChange={(event) => setMaxText(event.target.value)}
            placeholder={isDate ? 'before, e.g. 2026-12-31T23:59:59Z' : 'max'}
          />
        )}
      </div>
      <div className="row">
        {hasRequired && (
          <label className="checkbox">
            <input
              type="checkbox"
              checked={required}
              onChange={(event) => setRequired(event.target.checked)}
            />
            required (deny calls without this argument)
          </label>
        )}
        <button type="submit">Add constraint</button>
      </div>
      {error && <p className="error">{error}</p>}
    </form>
  )
}
