/**
 * Intention:
 *   Produce the real output of the page. Caveat mode: paste an existing
 *   token and get it back with the caveat block appended. Grant mode: issue
 *   a new token signed by the backend's root key.
 *
 * Implementation details:
 *   - availability comes from `GET /capabilities`: attenuation needs the
 *     root public key on the backend, issuing the root private key. When a
 *     capability is missing, the panel explains which setting enables it.
 *   - the resulting token is shown with its revocation ids (one per block),
 *     and cleared when mode, policies or expiry change, so a token never
 *     appears to match policies it was not built from.
 *   - the private key never reaches the browser: issuing is a request with
 *     policies and expiry only.
 *
 * Usage tips:
 *   <TokenPanel mode={mode} policies={policies} expiresAt={expiresAt}
 *               capabilities={capabilities} />
 */

import { useEffect, useState } from 'react'
import { attenuateToken, issueGrant } from '../api'
import type { Capabilities, Mode, TokenResult, ToolPolicy } from '../api'

interface Props {
  mode: Mode
  policies: ToolPolicy[]
  // undefined when the expiry field is empty or invalid
  expiresAt: string | undefined
  capabilities: Capabilities | null
}

export function TokenPanel({ mode, policies, expiresAt, capabilities }: Props) {
  const [inputToken, setInputToken] = useState('')
  const [result, setResult] = useState<TokenResult | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    setResult(null)
    setError(null)
  }, [mode, policies, expiresAt])

  async function run() {
    setResult(null)
    setError(null)
    try {
      if (mode === 'caveat') {
        setResult(await attenuateToken(policies, inputToken))
      } else if (expiresAt) {
        setResult(await issueGrant(policies, expiresAt))
      }
    } catch (caught) {
      setError((caught as Error).message)
    }
  }

  const isCaveat = mode === 'caveat'
  const isAvailable = isCaveat ? capabilities?.attenuate : capabilities?.issue
  const missingReason = isCaveat
    ? 'Attenuation is off: start the backend with AD_STUDIO_ROOT_PUBLIC_KEY or '
      + 'AD_STUDIO_ROOT_KEY_FILE.'
    : 'Issuing is off: start the backend with AD_STUDIO_ROOT_KEY_FILE.'
  const isReady = policies.length > 0 && (isCaveat ? inputToken.trim() !== '' : !!expiresAt)

  return (
    <section className="card">
      <h2>{isCaveat ? 'Restrict a token' : 'Issue token'}</h2>
      {!isAvailable ? (
        <p className="muted">{missingReason}</p>
      ) : (
        <>
          {isCaveat && (
            <textarea
              value={inputToken}
              onChange={(event) => setInputToken(event.target.value)}
              rows={4}
              spellCheck={false}
              placeholder="paste a base64 token to restrict"
              aria-label="token to restrict"
            />
          )}
          {!isCaveat && !expiresAt && <p className="muted">Set a valid expiry first.</p>}
          <button type="button" onClick={run} disabled={!isReady}>
            {isCaveat ? 'Append caveat block' : 'Issue'}
          </button>
        </>
      )}
      {error && <p className="error">{error}</p>}
      {result && (
        <div className="result">
          <p className="muted">
            Token with {result.block_count} block{result.block_count === 1 ? '' : 's'}:
          </p>
          <pre className="token">{result.token}</pre>
          <button type="button" onClick={() => navigator.clipboard.writeText(result.token)}>
            Copy
          </button>
          <details>
            <summary>Revocation ids</summary>
            <pre>{result.revocation_ids.join('\n')}</pre>
          </details>
        </div>
      )}
    </section>
  )
}
