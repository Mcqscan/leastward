/**
 * Intention:
 *   Form that adds one constraint to a tool policy: pick an argument of the
 *   tool, a constraint type offered for that argument's kind (the suggested
 *   ones first), fill in its parameters, and choose whether the argument is
 *   required.
 *
 * Implementation details:
 *   - arguments, their allowed constraint types and the suggested ones come
 *     from the issuer (`Tool.arguments`), so the form never offers a
 *     constraint the compiler would reject for the argument's type. On
 *     choosing an argument, its first suggested type is selected; the
 *     others stay available (a suggestion never applies by itself).
 *   - inputs are plain text, parsed with the helpers of `constraints.ts`;
 *     parse errors are shown inline and nothing is added. The value input
 *     holds the type's main parameter: values, domains, hosts, the
 *     directory or the prefix; the max input holds numeric and size
 *     bounds. URL schemes default to `https`.
 *   - `total_at_most` (a budget) takes its max like `at_most`; `max_calls`
 *     is never offered here (no argument), but by the tool card.
 *   - each typed string constraint and budget shows one line of help (what it accepts
 *     and refuses); `path_beneath` shows its precondition on the server.
 *   - `required` defaults to true (a missing argument denies); it is not
 *     offered for `all_items_in`, `forbid` and `max_items`, which pass when
 *     absent. On a list, it makes the list itself required.
 *   - pending values: whether a parameter input is filled but not added is
 *     reported through `onPendingChange(tool name, bool)`, and reset to
 *     false when the form unmounts, so the parent can refuse to approve
 *     while a constraint the user typed is not in the policy. The callback
 *     must keep its identity across renders (`useCallback`). The default
 *     schemes do not count.
 *
 * Usage tips:
 *   <AddConstraintForm tool={tool} onAdd={...} onPendingChange={...} />
 */

import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import type { Constraint, ConstraintType, Tool, ToolArgument } from '../api'
import {
  CONSTRAINT_HELP, formatPath, getOfferedTypeList, getTypeOptionLabel, parseCount, parseDate,
  parseDecimal, parseDomainList, parsePortList, parsePrefix, parseRoot, parseScalar,
  parseScalarList, parseSchemeList,
} from '../constraints'

const DEFAULT_SCHEMES = 'https'

const VALUE_PLACEHOLDERS: Partial<Record<ConstraintType, string>> = {
  equals: 'value',
  forbid: 'value',
  one_of: 'values, comma-separated',
  all_items_in: 'values, comma-separated',
  email_in_domain: 'domains, comma-separated, e.g. example.com',
  email_list_in_domain: 'domains, comma-separated, e.g. example.com',
  url_host_in: 'hosts, comma-separated, e.g. api.example.com',
  path_beneath: 'directory, e.g. /data/projects',
  name_prefix: 'prefix, e.g. agent/',
}

const MAX_PLACEHOLDERS: Partial<Record<ConstraintType, string>> = {
  at_most: 'max',
  between: 'max',
  date_range: 'before, e.g. 2026-12-31T23:59:59Z',
  max_length: 'max bytes',
  max_items: 'max items',
  total_at_most: 'max total',
}

interface Props {
  tool: Tool
  onAdd: (constraint: Constraint) => void
  onPendingChange: (toolName: string, isPending: boolean) => void
}

function getFirstType(argument: ToolArgument | undefined): ConstraintType {
  return argument ? getOfferedTypeList(argument)[0] : 'equals'
}

export function AddConstraintForm({ tool, onAdd, onPendingChange }: Props) {
  const [argumentIndex, setArgumentIndex] = useState(0)
  const [type, setType] = useState<ConstraintType>(getFirstType(tool.arguments[0]))
  const [valueText, setValueText] = useState('')
  const [minText, setMinText] = useState('')
  const [maxText, setMaxText] = useState('')
  const [schemesText, setSchemesText] = useState(DEFAULT_SCHEMES)
  const [portsText, setPortsText] = useState('')
  const [includeSubdomains, setIncludeSubdomains] = useState(false)
  const [required, setRequired] = useState(true)
  const [error, setError] = useState<string | null>(null)

  const isPending = [valueText, minText, maxText, portsText].some((text) => text.trim() !== '')
    || schemesText.trim() !== DEFAULT_SCHEMES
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
    setType(getFirstType(tool.arguments[index]))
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
      case 'email_in_domain':
      case 'email_list_in_domain':
        return {
          ...withRequired,
          domains: parseDomainList(valueText, 'domains'),
          include_subdomains: includeSubdomains,
        }
      case 'url_host_in':
        return {
          ...withRequired,
          hosts: parseDomainList(valueText, 'hosts'),
          include_subdomains: includeSubdomains,
          schemes: parseSchemeList(schemesText),
          ports: parsePortList(portsText),
        }
      case 'path_beneath':
        return { ...withRequired, root: parseRoot(valueText) }
      case 'name_prefix':
        return { ...withRequired, prefix: parsePrefix(valueText) }
      case 'max_length':
        return { ...withRequired, max: parseCount(maxText, 'max bytes') }
      case 'max_items':
        return { ...base, max: parseCount(maxText, 'max items') }
      case 'total_at_most':
        return { ...withRequired, max: parseDecimal(maxText, 'max total') }
      case 'max_calls':
        throw new Error('the call limit is set for the tool, not an argument')
    }
  }

  function submit(event: FormEvent) {
    event.preventDefault()
    try {
      onAdd(buildConstraint())
      setValueText('')
      setMinText('')
      setMaxText('')
      setSchemesText(DEFAULT_SCHEMES)
      setPortsText('')
      setIncludeSubdomains(false)
      setError(null)
    } catch (caught) {
      setError((caught as Error).message)
    }
  }

  const valuePlaceholder = VALUE_PLACEHOLDERS[type]
  const maxPlaceholder = MAX_PLACEHOLDERS[type]
  const hasMin = type === 'at_least' || type === 'between' || type === 'date_range'
  const isDate = type === 'date_range'
  const isUrl = type === 'url_host_in'
  const hasSubdomains = isUrl || type === 'email_in_domain' || type === 'email_list_in_domain'
  const hasRequired = type !== 'all_items_in' && type !== 'forbid' && type !== 'max_items'
  const help = CONSTRAINT_HELP[type]
  const kindText = argument.item_kind ? `${argument.kind} of ${argument.item_kind}`
    : argument.kind
  const formatText = argument.format ?? argument.item_format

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
              {formatPath(item.path)} ({item.item_kind ? `${item.kind} of ${item.item_kind}`
                : item.kind})
            </option>
          ))}
        </select>
        <select
          value={type}
          onChange={(event) => setType(event.target.value as ConstraintType)}
          aria-label="constraint type"
        >
          {getOfferedTypeList(argument).map((item) => (
            <option key={item} value={item}>{getTypeOptionLabel(argument, item)}</option>
          ))}
        </select>
      </div>
      {argument.description && <p className="muted">{argument.description}</p>}
      {formatText && (
        <p className="muted">
          {kindText}, format <code>{formatText}</code>
        </p>
      )}
      {help && <p className={type === 'path_beneath' ? 'warning' : 'muted'}>{help}</p>}
      <div className="row">
        {valuePlaceholder && (
          <input
            value={valueText}
            onChange={(event) => setValueText(event.target.value)}
            placeholder={valuePlaceholder}
          />
        )}
        {hasMin && (
          <input
            value={minText}
            onChange={(event) => setMinText(event.target.value)}
            placeholder={isDate ? 'after, e.g. 2026-01-01T00:00:00Z' : 'min'}
          />
        )}
        {maxPlaceholder && (
          <input
            value={maxText}
            onChange={(event) => setMaxText(event.target.value)}
            placeholder={maxPlaceholder}
          />
        )}
      </div>
      {isUrl && (
        <div className="row">
          <input
            value={schemesText}
            onChange={(event) => setSchemesText(event.target.value)}
            placeholder="schemes, e.g. https"
            aria-label="URL schemes"
          />
          <input
            value={portsText}
            onChange={(event) => setPortsText(event.target.value)}
            placeholder="ports (optional), e.g. 443"
            aria-label="URL ports"
          />
        </div>
      )}
      <div className="row">
        {hasSubdomains && (
          <label className="checkbox">
            <input
              type="checkbox"
              checked={includeSubdomains}
              onChange={(event) => setIncludeSubdomains(event.target.checked)}
            />
            also subdomains
          </label>
        )}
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
