/**
 * Intention:
 *   Single-page ad_studio UI: load the MCP (Model Context Protocol) tools
 *   from the backend, let the user choose which tools are allowed and with
 *   which argument constraints, show the compiled Biscuit Datalog live,
 *   dry-run tool calls against it, and produce the result. Two modes share
 *   the same editor: caveat (restrict an existing token by appending a
 *   block) and grant (issue a new token, with a required expiry).
 *
 * Implementation details:
 *   - policy state: `(server, tool) key -> constraint list | absent`; a
 *     tool is allowed iff it has an entry. It is kept when switching mode.
 *     The request body is rebuilt in catalog order with `useMemo`, so
 *     children only see a new `policies` reference when it really changes.
 *   - grant expiry: an RFC 3339 text field, prefilled with now + 24h;
 *     `expiresAt` is undefined while the field is empty or invalid.
 *   - the Datalog preview recompiles on every change of mode, policies or
 *     expiry; the latest response wins (older in-flight responses are
 *     ignored). Backend 422 messages are shown in place of the preview.
 *   - capabilities (`GET /capabilities`) decide whether the token panel can
 *     attenuate / issue; a failed capability request just disables both.
 *   - layout: tool cards on the left, preview + dry run + token panel on
 *     the right; a single column on narrow screens.
 *
 * Usage tips:
 *   pnpm dev   (with the backend running, see the root README)
 */

import { useEffect, useMemo, useState } from 'react'
import { compilePolicies, fetchCapabilities, fetchTools } from './api'
import type { Capabilities, Constraint, Mode, Server, ToolPolicy } from './api'
import { parseDate } from './constraints'
import { DryRunPanel } from './components/DryRunPanel'
import { TokenPanel } from './components/TokenPanel'
import { ToolPolicyCard } from './components/ToolPolicyCard'
import './App.css'

const DAY_MS = 24 * 60 * 60 * 1000

function getToolKey(server: string, tool: string): string {
  return JSON.stringify([server, tool])
}

function parseExpiry(text: string): { value?: string, error?: string } {
  try {
    return { value: parseDate(text, 'expiry') }
  } catch (caught) {
    return { error: (caught as Error).message }
  }
}

export default function App() {
  const [serverList, setServerList] = useState<Server[] | null>(null)
  const [loadError, setLoadError] = useState<string | null>(null)
  const [capabilities, setCapabilities] = useState<Capabilities | null>(null)
  const [mode, setMode] = useState<Mode>('caveat')
  const [expiryText, setExpiryText] = useState(
    () => new Date(Date.now() + DAY_MS).toISOString().replace(/\.\d{3}Z$/, 'Z'),
  )
  const [constraintsByKey, setConstraintsByKey] = useState<Record<string, Constraint[]>>({})
  const [datalog, setDatalog] = useState<string | null>(null)
  const [compileError, setCompileError] = useState<string | null>(null)

  useEffect(() => {
    fetchTools()
      .then((response) => setServerList(response.servers))
      .catch((error: Error) => setLoadError(error.message))
    fetchCapabilities()
      .then(setCapabilities)
      .catch(() => setCapabilities({ issue: false, attenuate: false, root_public_key: null }))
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

  const expiry = useMemo(() => parseExpiry(expiryText), [expiryText])
  const expiresAt = mode === 'grant' ? expiry.value : undefined

  useEffect(() => {
    if (policies.length === 0) {
      setDatalog(null)
      setCompileError(null)
      return
    }
    let isCurrent = true
    compilePolicies(mode, policies, expiresAt)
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
  }, [mode, policies, expiresAt])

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
        <div className="mode-switch" role="radiogroup" aria-label="mode">
          {(['caveat', 'grant'] as const).map((item) => (
            <button
              key={item}
              type="button"
              role="radio"
              aria-checked={mode === item}
              className={mode === item ? 'active' : ''}
              onClick={() => setMode(item)}
            >
              {item === 'caveat' ? 'Restrict a token' : 'Issue a grant'}
            </button>
          ))}
        </div>
        <p className="muted">
          {mode === 'caveat'
            ? 'Choose the tools an agent may call and restrict their arguments. The result is '
              + 'a Biscuit caveat block appended to an existing token; it can only narrow it.'
            : 'Choose the tools a new token grants and restrict their arguments. The token is '
              + 'signed with the root key on the server and expires at the given time.'}
        </p>
        {mode === 'grant' && (
          <div className="row expiry">
            <label htmlFor="expiry">Expires at</label>
            <input
              id="expiry"
              value={expiryText}
              onChange={(event) => setExpiryText(event.target.value)}
              placeholder="2026-12-31T23:59:59Z"
            />
            {expiry.error && <span className="error">{expiry.error}</span>}
          </div>
        )}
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
            <h2>{mode === 'caveat' ? 'Caveat block' : 'Grant (authority block)'}</h2>
            {policies.length === 0 && (
              <p className="muted">No tool allowed yet: tick a tool on the left.</p>
            )}
            {compileError && <p className="error">{compileError}</p>}
            {datalog && <pre>{datalog}</pre>}
          </section>
          <DryRunPanel
            mode={mode}
            serverList={serverList}
            policies={policies}
            expiresAt={expiresAt}
          />
          <TokenPanel
            mode={mode}
            policies={policies}
            expiresAt={expiresAt}
            capabilities={capabilities}
          />
        </div>
      </div>
    </main>
  )
}
