/**
 * Intention:
 *   Test the current tool policies against one tool call: pick any tool of
 *   the catalog (including tools the policies do not allow), enter
 *   its arguments as JSON, and see whether the call is allowed or denied,
 *   why, and which facts were projected from the call.
 *
 * Implementation details:
 *   - caveat mode: the backend signs a throwaway token granting every tool
 *     and appends the caveat block; grant mode: the backend signs the grant
 *     alone (with its expiry) using a throwaway key. Either way any deny
 *     comes from the policies being edited.
 *   - the argument list of the selected tool is shown as a reminder of
 *     what the call can contain.
 *   - the result is cleared whenever mode, policies, expiry, tool or
 *     arguments change, so a stale verdict is never shown.
 *
 * Usage tips:
 *   <DryRunPanel mode={mode} serverList={servers} policies={policyList}
 *                expiresAt={expiresAt} />
 */

import { useEffect, useState } from 'react'
import { dryRun } from '../api'
import type { DryRunResult, Mode, Server, ToolPolicy } from '../api'
import { formatPath } from '../constraints'

interface Props {
  mode: Mode
  serverList: Server[]
  policies: ToolPolicy[]
  // grant mode only; undefined when the expiry field is empty or invalid
  expiresAt: string | undefined
}

export function DryRunPanel({ mode, serverList, policies, expiresAt }: Props) {
  const toolKeyList = serverList.flatMap((server) =>
    server.tools.map((tool) => ({ server: server.server, tool })),
  )
  const [selectedIndex, setSelectedIndex] = useState(0)
  const [argumentsText, setArgumentsText] = useState('{}')
  const [result, setResult] = useState<DryRunResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    setResult(null)
  }, [mode, policies, expiresAt, selectedIndex, argumentsText])

  const selected = toolKeyList[selectedIndex]
  if (!selected) {
    return null
  }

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
      setResult(await dryRun(mode, policies, {
        server: selected.server, tool: selected.tool.name, arguments: argumentsDict,
      }, expiresAt))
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
        {toolKeyList.map((item, index) => (
          <option key={`${item.server}/${item.tool.name}`} value={index}>
            {item.server} / {item.tool.name}
          </option>
        ))}
      </select>
      {selected.tool.arguments.length > 0 && (
        <p className="muted">
          Arguments:{' '}
          {selected.tool.arguments
            .map((argument) => `${formatPath(argument.path)}: ${argument.kind}`)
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
