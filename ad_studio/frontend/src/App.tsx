/**
 * Intention:
 *   Single-page ad_studio UI: load the MCP (Model Context Protocol) tools
 *   from the backend, let the user choose which tools a caveat block
 *   allows and with which argument constraints, show the compiled Biscuit
 *   Datalog live, and dry-run tool calls against it.
 *
 * Implementation details:
 *   - policy state: `(server, tool) key -> constraint list | absent`; a
 *     tool is allowed iff it has an entry. The request body is rebuilt in
 *     catalog order with `useMemo`, so children only see a new `policies`
 *     reference when the policies actually change.
 *   - the Datalog preview recompiles on every policy change; the latest
 *     response wins (older in-flight responses are ignored). Backend 422
 *     messages are shown in place of the preview.
 *   - layout: tool cards on the left, Datalog preview + dry run on the
 *     right; a single column on narrow screens.
 *
 * Usage tips:
 *   pnpm dev   (with the backend running, see the root README)
 */

import { useEffect, useMemo, useState } from 'react'
import { compileCaveats, fetchTools } from './api'
import type { Constraint, Server, ToolPolicy } from './api'
import { DryRunPanel } from './components/DryRunPanel'
import { ToolPolicyCard } from './components/ToolPolicyCard'
import './App.css'

function getToolKey(server: string, tool: string): string {
  return JSON.stringify([server, tool])
}

export default function App() {
  const [serverList, setServerList] = useState<Server[] | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [constraintsByKey, setConstraintsByKey] = useState<Record<string, Constraint[]>>({})
  const [datalog, setDatalog] = useState<string | null>(null)
  const [compileError, setCompileError] = useState<string | null>(null)

  useEffect(() => {
    fetchTools()
      .then((response) => setServerList(response.servers))
      .catch((error: Error) => setLoadError(error.message))
  }, [])

  const policies = useMemo<ToolPolicy[]>(() => {
    const policyList: ToolPolicy[] = []
    for (const server of serverList ?? []) {
      for (const tool of server.tools) {
        const constraints = constraintsByKey[getToolKey(server.server, tool.name)]
        if (constraints) {
          policyList.push({ server: server.server, tool: tool.name, constraints })
        }
      }
    }
    return policyList
  }, [serverList, constraintsByKey])

  useEffect(() => {
    if (policies.length === 0) {
      setDatalog(null)
      setCompileError(null)
      return
    }
    let isCurrent = true
    compileCaveats(policies)
      .then((response) => {
        if (isCurrent) {
          setDatalog(response.datalog)
          setCompileError(null)
        }
      })
      .catch((error: Error) => {
        if (isCurrent) {
          setDatalog(null)
          setCompileError(error.message)
        }
      })
    return () => {
      isCurrent = false
    }
  }, [policies])

  function setToolConstraints(key: string, constraints: Constraint[] | null) {
    setConstraintsByKey((previous) => {
      const next = { ...previous }
      if (constraints === null) {
        delete next[key]
      } else {
        next[key] = constraints
      }
      return next
    })
  }

  if (loadError) {
    return <main className="page"><p className="error">Could not load tools: {loadError}</p></main>
  }
  if (!serverList) {
    return <main className="page"><p className="muted">Loading tools…</p></main>
  }

  return (
    <main className="page">
      <header>
        <h1>ad_studio</h1>
        <p className="muted">
          Choose the tools an agent may call and restrict their arguments. The result is a
          Biscuit caveat block to append to an existing token.
        </p>
      </header>
      <div className="columns">
        <div className="column">
          {serverList.map((server) => (
            <div key={server.server}>
              <h2>{server.server}</h2>
              {server.tools.map((tool) => {
                const key = getToolKey(server.server, tool.name)
                return (
                  <ToolPolicyCard
                    key={key}
                    tool={tool}
                    constraints={constraintsByKey[key] ?? null}
                    onChange={(constraints) => setToolConstraints(key, constraints)}
                  />
                )
              })}
            </div>
          ))}
        </div>
        <div className="column">
          <section className="card">
            <h2>Caveat block</h2>
            {policies.length === 0 && (
              <p className="muted">No tool allowed yet: tick a tool on the left.</p>
            )}
            {compileError && <p className="error">{compileError}</p>}
            {datalog && <pre>{datalog}</pre>}
          </section>
          <DryRunPanel serverList={serverList} policies={policies} />
        </div>
      </div>
    </main>
  )
}
