/**
 * Intention:
 *   Consent page of Leastward, served by the issuer at `/consent?request=<id>`
 *   during the OAuth authorization of an MCP (Model Context Protocol)
 *   client: show who asks for what (client, gateway server, signed-in
 *   user), let the user choose which of the tools their organisation grants
 *   them the client may call, with which argument constraints and budgets
 *   (a total over calls, a number of calls) and for how long, preview and
 *   dry-run the result, then approve or deny.
 *
 * Implementation details:
 *   - the request comes from the consent API (`fetchConsentRequest`); when
 *     it cannot be loaded, the reason is shown instead of the page.
 *   - policy state: `tool name -> constraint list | absent`; a tool is
 *     allowed iff it has an entry. No tool is allowed at first (least
 *     privilege): the user ticks what the client needs. The request body is
 *     rebuilt in the tools' order with `useMemo`, so children only see a
 *     new `policies` reference when it really changes.
 *   - the caveat block preview recompiles on every change; the latest
 *     response wins (older in-flight responses are ignored). Issuer 422
 *     messages are shown in place of the preview.
 *   - each compile answer also lists the arguments of the allowed tools
 *     that look sensitive (a recipient, a URL, a path, a branch) and are
 *     left unconstrained; they are named next to the Approve button, with
 *     the suggested constraint. A notice does not block approval.
 *   - the header names the host the authorization goes back to (the redirect
 *     URI's). For a client the operator did not register (identified by its
 *     client metadata document), it also names the document's host, and
 *     warns when the redirect URI is on a loopback host: any local program
 *     can claim such a client (MCP authorization, security
 *     considerations).
 *   - lifetime: default one hour, or the operator maximum if shorter.
 *   - approve / deny: the issuer answers with the client's redirect URI
 *     (code or `access_denied`), which the page navigates to. Buttons stay
 *     disabled while a decision is in flight.
 *   - Approve is also refused while a tool's constraint or call limit form
 *     holds values not added (`pendingToolNameSet`): the user
 *     likely meant to restrict that tool, and approving would issue the
 *     token without the restriction. The tools are named under the button.
 *   - layout: tool cards on the left; decision, preview and dry run on the
 *     right; a single column on narrow screens.
 *
 * Usage tips:
 *   pnpm dev   (with the issuer running, see the README)
 */

import { useCallback, useEffect, useMemo, useState } from 'react'
import { ApiError, approve, compilePolicies, deny, fetchConsentRequest, getRequestId } from './api'
import type { ConsentRequest, Constraint, Notice, ToolPolicy } from './api'
import { CONSTRAINT_LABELS, describeSensitiveKind, formatPath } from './constraints'
import { DryRunPanel } from './components/DryRunPanel'
import { ToolPolicyCard } from './components/ToolPolicyCard'
import './App.css'

const MINUTE_S = 60
const HOUR_S = 60 * MINUTE_S
const DAY_S = 24 * HOUR_S
const DEFAULT_LIFETIME_S = HOUR_S
const LIFETIME_PRESET_LIST = [15 * MINUTE_S, HOUR_S, 8 * HOUR_S, DAY_S, 7 * DAY_S, 30 * DAY_S]
const RESTART_HINT = 'Start again from the application that sent you here.'
const LOOPBACK_HOST_SET = new Set(['127.0.0.1', '[::1]', 'localhost'])

function formatDuration(seconds: number): string {
  const [count, unit] = seconds % DAY_S === 0 ? [seconds / DAY_S, 'day']
    : seconds % HOUR_S === 0 ? [seconds / HOUR_S, 'hour']
      : seconds % MINUTE_S === 0 ? [seconds / MINUTE_S, 'minute']
        : [seconds, 'second']
  return `${count} ${unit}${count === 1 ? '' : 's'}`
}

/** The lifetime options: the presets below the operator maximum, then the maximum. */
function getLifetimeOptionList(maxSeconds: number): number[] {
  const optionList = LIFETIME_PRESET_LIST.filter((seconds) => seconds < maxSeconds)
  return [...optionList, maxSeconds]
}

/**
 * Describe why the request could not be loaded: an expired sign-in (401),
 * an unknown or expired request (404), or another error. A missing request
 * id is described by the page itself.
 */
function describeLoadError(error: Error): string {
  if (error instanceof ApiError && error.status === 401) {
    return `You are not signed in, or your sign-in expired. ${RESTART_HINT}`
  }
  if (error instanceof ApiError && error.status === 404) {
    return `This authorization request is unknown or has expired. ${RESTART_HINT}`
  }
  return `Could not load the authorization request: ${error.message}`
}

export default function App() {
  const requestId = useMemo(getRequestId, [])
  const [consent, setConsent] = useState<ConsentRequest | null>(null)
  const [loadError, setLoadError] = useState<string | null>(
    requestId ? null : `No authorization request in the address. ${RESTART_HINT}`,
  )
  const [constraintsByTool, setConstraintsByTool] = useState<Record<string, Constraint[]>>({})
  const [pendingToolNameSet, setPendingToolNameSet] = useState<ReadonlySet<string>>(new Set())
  const [lifetimeSeconds, setLifetimeSeconds] = useState(DEFAULT_LIFETIME_S)
  const [datalog, setDatalog] = useState<string | null>(null)
  const [compileError, setCompileError] = useState<string | null>(null)
  const [noticeList, setNoticeList] = useState<Notice[]>([])
  const [isDeciding, setIsDeciding] = useState(false)
  const [decisionError, setDecisionError] = useState<string | null>(null)

  useEffect(() => {
    if (!requestId) {
      return
    }
    fetchConsentRequest(requestId)
      .then((response) => {
        setConsent(response)
        setLifetimeSeconds(Math.min(DEFAULT_LIFETIME_S, response.max_lifetime_seconds))
      })
      .catch((error: Error) => setLoadError(describeLoadError(error)))
  }, [requestId])

  const policies = useMemo<ToolPolicy[]>(() => {
    const policyList: ToolPolicy[] = []
    for (const tool of consent?.tools ?? []) {
      const constraints = constraintsByTool[tool.name]
      if (consent && constraints) {
        policyList.push({ server: consent.server, tool: tool.name, constraints })
      }
    }
    return policyList
  }, [consent, constraintsByTool])

  useEffect(() => {
    if (!consent || policies.length === 0) {
      setDatalog(null)
      setCompileError(null)
      setNoticeList([])
      return
    }
    let isCurrent = true
    compilePolicies(consent, policies)
      .then((response) => {
        if (isCurrent) {
          setDatalog(response.datalog)
          setNoticeList(response.notices)
          setCompileError(null)
        }
      })
      .catch((error: Error) => {
        if (isCurrent) {
          setDatalog(null)
          setNoticeList([])
          setCompileError(error.message)
        }
      })
    return () => {
      isCurrent = false
    }
  }, [consent, policies])

  function setToolConstraints(toolName: string, constraints: Constraint[] | null) {
    setConstraintsByTool((previous) => {
      const next = { ...previous }
      if (constraints === null) {
        delete next[toolName]
      } else {
        next[toolName] = constraints
      }
      return next
    })
  }

  // stable identity: the constraint forms call it from an effect
  const setToolPending = useCallback((toolName: string, isPending: boolean) => {
    setPendingToolNameSet((previous) => {
      if (previous.has(toolName) === isPending) {
        return previous
      }
      const next = new Set(previous)
      if (isPending) {
        next.add(toolName)
      } else {
        next.delete(toolName)
      }
      return next
    })
  }, [])

  async function decide(isApproved: boolean) {
    if (!consent) {
      return
    }
    setIsDeciding(true)
    setDecisionError(null)
    try {
      const { redirect_uri: redirectUri } = isApproved
        ? await approve(consent, policies, lifetimeSeconds)
        : await deny(consent)
      // the page is left: buttons stay disabled
      window.location.assign(redirectUri)
    } catch (caught) {
      setDecisionError((caught as Error).message)
      setIsDeciding(false)
    }
  }

  if (loadError) {
    return <main className="page"><p className="error">{loadError}</p></main>
  }
  if (!consent) {
    return <main className="page"><p className="muted">Loading the authorization request…</p></main>
  }

  const redirectHost = new URL(consent.client.redirect_uri).hostname
  const pendingToolNameList = consent.tools
    .map((tool) => tool.name)
    .filter((name) => pendingToolNameSet.has(name))
  return (
    <main className="page">
      <header>
        <h1>Authorize {consent.client.name}</h1>
        <p>
          <strong>{consent.client.name}</strong> (<code>{consent.client.client_id}</code>) asks
          for a token to call the tools of <code>{consent.server}</code> on your behalf.
          Signed in as <code>{consent.user}</code>.
        </p>
        <p>
          The authorization goes back to <code>{redirectHost}</code>.
          {consent.client.metadata_document && (
            <> Your organisation did not register this client: it is identified by its
              metadata document at <code>{new URL(consent.client.client_id).hostname}</code>.</>
          )}
        </p>
        {consent.client.metadata_document && LOOPBACK_HOST_SET.has(redirectHost) && (
          <p className="warning">
            The authorization goes to a program on this computer (<code>{redirectHost}</code>),
            and any local program can claim this client's name. Approve only if you have just
            started this sign-in from {consent.client.name}.
          </p>
        )}
        <p className="muted">
          Tick the tools it may call and restrict their arguments: the token can only do what
          you allow here, within what your organisation grants you.
        </p>
      </header>
      <div className="columns">
        <div className="column">
          <h2>Tools of {consent.server}</h2>
          {consent.tools.length === 0 && (
            <p className="muted">Your organisation grants you no tool on this server.</p>
          )}
          {consent.tools.map((tool) => (
            <ToolPolicyCard
              key={tool.name}
              tool={tool}
              constraints={constraintsByTool[tool.name] ?? null}
              onChange={(constraints) => setToolConstraints(tool.name, constraints)}
              onPendingChange={setToolPending}
            />
          ))}
        </div>
        <div className="column">
          <section className="card decision">
            <h2>Decision</h2>
            <div className="row">
              <label htmlFor="lifetime">Valid for</label>
              <select
                id="lifetime"
                value={lifetimeSeconds}
                onChange={(event) => setLifetimeSeconds(Number(event.target.value))}
              >
                {getLifetimeOptionList(consent.max_lifetime_seconds).map((seconds) => (
                  <option key={seconds} value={seconds}>{formatDuration(seconds)}</option>
                ))}
              </select>
            </div>
            <div className="row">
              <button
                type="button"
                onClick={() => decide(true)}
                disabled={
                  isDeciding || policies.length === 0 || compileError !== null
                  || pendingToolNameList.length > 0
                }
              >
                Approve
              </button>
              <button
                type="button"
                className="secondary"
                onClick={() => decide(false)}
                disabled={isDeciding}
              >
                Deny
              </button>
            </div>
            {policies.length === 0 && (
              <p className="muted">Tick at least one tool to approve.</p>
            )}
            {pendingToolNameList.length > 0 && (
              <p className="warning">
                A constraint is filled in but not added for{' '}
                {pendingToolNameList.map((name, index) => (
                  <span key={name}>{index > 0 && ', '}<code>{name}</code></span>
                ))}
                : click &ldquo;Add constraint&rdquo; or &ldquo;Limit calls&rdquo;, or clear
                the form, before approving.
              </p>
            )}
            {noticeList.length > 0 && (
              <div className="warning">
                <p>These arguments look sensitive and are not limited:</p>
                <ul>
                  {noticeList.map((notice) => (
                    <li key={`${notice.tool} ${formatPath(notice.path)}`}>
                      <code>{formatPath(notice.path)}</code> of <code>{notice.tool}</code>{' '}
                      looks like {describeSensitiveKind(notice.suggested_types)}; consider
                      &ldquo;{CONSTRAINT_LABELS[notice.suggested_types[0].type]}&rdquo;.
                    </li>
                  ))}
                </ul>
              </div>
            )}
            {decisionError && <p className="error">{decisionError}</p>}
          </section>
          <section className="card">
            <h2>Restrictions (caveat block)</h2>
            {policies.length === 0 && (
              <p className="muted">No tool allowed yet: tick a tool on the left.</p>
            )}
            {compileError && <p className="error">{compileError}</p>}
            {datalog && <pre>{datalog}</pre>}
          </section>
          <DryRunPanel consent={consent} policies={policies} />
        </div>
      </div>
    </main>
  )
}
