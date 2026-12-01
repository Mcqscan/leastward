/**
 * Intention:
 *   Test the user's choices against one tool call before approving: pick
 *   any tool the user is granted (including tools not ticked), enter its
 *   arguments as JSON, and see whether the call would be allowed or denied,
 *   why, and which facts were projected from the call.
 *
 * Implementation details:
 *   - the issuer authorizes the call as the gateway would, against the real
 *     root block (the user's rights, bound to the server) plus the caveat
 *     block of the current choices, signed by a throwaway key.
 *   - budgets are counted as for the token's first call (nothing spent
 *     yet); when the selected tool has one, the panel says so.
 *   - the argument list of the selected tool is shown as a reminder of
 *     what the call can contain, with each argument's format.
 *   - a denial shows the reason the agent would get, one line per failed
 *     check.
 *   - the result is cleared whenever policies, tool or arguments change,
 *     so a stale verdict is never shown.
 *
 * Usage tips:
 *   <DryRunPanel consent={consent} policies={policyList} />
 */

import { useEffect, useState } from 'react'
import { dryRun } from '../api'
import type { ConsentRequest, DryRunResult, ToolPolicy } from '../api'
import { formatPath } from '../constraints'

interface Props {
  consent: ConsentRequest
  policies: ToolPolicy[]
}

export function DryRunPanel({ consent, policies }: Props) {
  const [selectedIndex, setSelectedIndex] = useState(0)
  const [argumentsText, setArgumentsText] = useState('{}')
  const [result, setResult] = useState<DryRunResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    setResult(null)
  }, [policies, selectedIndex, argumentsText])

  const selected = consent.tools[selectedIndex]
  if (!selected) {
    return null
  }
  const hasBudget = policies.some((policy) => policy.tool === selected.name
    && policy.constraints.some((constraint) => constraint.type === 'total_at_most'
      || constraint.type === 'max_calls'))

  async function run() {
    setError(null)
    setResult(null)
    let argumentsDict: Record<string, unknown>
    try {
      argumentsDict = JSON.parse(argumentsText)
    } catch {
      setError('arguments: invalid JSON')
      return
    }
    if (typeof argumentsDict !== 'object' || argumentsDict === null
        || Array.isArray(argumentsDict)) {
      setError('arguments: must be a JSON object')
      return
    }
    try {
      setResult(await dryRun(consent, policies, {
        tool: selected.name, arguments: argumentsDict,
      }))
    } catch (caught) {
      setError((caught as Error).message)
    }
  }

  return (
    <section className="card">
      <h2>Dry run</h2>
      <select
        value={selectedIndex}
        onChange={(event) => setSelectedIndex(Number(event.target.value))}
        aria-label="tool to call"
      >
        {consent.tools.map((tool, index) => (
          <option key={tool.name} value={index}>{tool.name}</option>
        ))}
      </select>
      {selected.arguments.length > 0 && (
        <p className="muted">
          Arguments:{' '}
          {selected.arguments
            .map((argument) => {
              const format = argument.format ?? argument.item_format
              return `${formatPath(argument.path)}: ${argument.kind}`
                + (format ? ` (${format})` : '')
            })
            .join(', ')}
        </p>
      )}
      <textarea
        value={argumentsText}
        onChange={(event) => setArgumentsText(event.target.value)}
        rows={6}
        spellCheck={false}
        aria-label="call arguments as JSON"
      />
      <button type="button" onClick={run} disabled={policies.length === 0}>
        Run
      </button>
      {policies.length === 0 && <p className="muted">Allow at least one tool first.</p>}
      {hasBudget && (
        <p className="muted">Budgets are counted as for the token&rsquo;s first call.</p>
      )}
      {error && <p className="error">{error}</p>}
      {result && (
        <div className="result">
          <p className={result.allowed ? 'verdict allowed' : 'verdict denied'}>
            {result.allowed ? 'Allowed' : 'Denied'}
          </p>
          {result.reason && <pre>{result.reason}</pre>}
          {result.authorizer_datalog && (
            <details>
              <summary>Facts projected from the call</summary>
              <pre>{result.authorizer_datalog}</pre>
            </details>
          )}
        </div>
      )}
    </section>
  )
}
