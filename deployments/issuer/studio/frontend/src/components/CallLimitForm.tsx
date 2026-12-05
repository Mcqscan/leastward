/**
 * Form that limits how many times the token may call one tool.
 *
 * The limit is a budget (`max_calls`), counted by the server over all calls
 * with the token.
 *
 * Implementation details:
 *   - the limit is a whole number, parsed with `parseCount`; a parse error
 *     is shown inline and nothing is added. The parent shows the form only
 *     while the tool has no call limit (a second one would be refused as a
 *     duplicate budget).
 *   - pending values: whether the input is filled but not added is
 *     reported through `onPendingChange(bool)`, and reset to false when the
 *     form unmounts, as the constraint form does. The callback must keep
 *     its identity across renders (`useCallback`).
 *
 * Usage tips:
 *   <CallLimitForm onAdd={...} onPendingChange={...} />
 */

import { useEffect, useState } from 'react'
import type { FormEvent } from 'react'
import type { Constraint } from '../api'
import { MAX_CALLS_HELP, parseCount } from '../constraints'

interface Props {
  onAdd: (constraint: Constraint) => void
  onPendingChange: (isPending: boolean) => void
}

export function CallLimitForm({ onAdd, onPendingChange }: Props) {
  const [maxText, setMaxText] = useState('')
  const [error, setError] = useState<string | null>(null)

  const isPending = maxText.trim() !== ''
  useEffect(() => {
    onPendingChange(isPending)
    return () => onPendingChange(false)
  }, [isPending, onPendingChange])

  function submit(event: FormEvent) {
    event.preventDefault()
    try {
      onAdd({ type: 'max_calls', max: parseCount(maxText, 'max calls') })
      setMaxText('')
      setError(null)
    } catch (caught) {
      setError((caught as Error).message)
    }
  }

  return (
    <form className="add-constraint" onSubmit={submit}>
      <div className="row">
        <input
          value={maxText}
          onChange={(event) => setMaxText(event.target.value)}
          placeholder="max calls"
          aria-label="max calls"
        />
        <button type="submit">Limit calls</button>
      </div>
      <p className="muted">{MAX_CALLS_HELP}</p>
      {error && <p className="error">{error}</p>}
    </form>
  )
}
