/**
 * Intention:
 *   Card for one tool the user is granted: allow or disallow it for the
 *   client (caveat block of the issued token), and when allowed, list its
 *   constraints (removable), offer the form to add more, and the form that
 *   limits the number of calls (`max_calls`, a budget).
 *
 * Implementation details:
 *   - the policy (or null when the tool is not allowed) lives in the
 *     parent and changes go through `onChange`.
 *   - disallowing a tool drops its constraints.
 *   - the call limit form is shown while the tool has no `max_calls`; once
 *     added, the limit is listed with the constraints.
 *   - `onPendingChange(tool name, bool)` tells the parent whether either
 *     form holds values not added yet; the card keeps each form's state
 *     and reports their union.
 *
 * Usage tips:
 *   <ToolPolicyCard tool={tool} constraints={list | null} onChange={...}
 *                   onPendingChange={...} />
 */

import { useCallback, useEffect, useState } from 'react'
import type { Constraint, Tool } from '../api'
import { describeConstraint } from '../constraints'
import { AddConstraintForm } from './AddConstraintForm'
import { CallLimitForm } from './CallLimitForm'

interface Props {
  tool: Tool
  // null: the tool is not allowed by the caveat block
  constraints: Constraint[] | null
  onChange: (constraints: Constraint[] | null) => void
  onPendingChange: (toolName: string, isPending: boolean) => void
}

export function ToolPolicyCard({ tool, constraints, onChange, onPendingChange }: Props) {
  const isAllowed = constraints !== null
  const hasCallLimit = constraints?.some((constraint) => constraint.type === 'max_calls')
  const [isConstraintPending, setConstraintPending] = useState(false)
  const [isCallLimitPending, setCallLimitPending] = useState(false)

  const isPending = isConstraintPending || isCallLimitPending
  useEffect(() => {
    onPendingChange(tool.name, isPending)
    return () => onPendingChange(tool.name, false)
  }, [tool.name, isPending, onPendingChange])

  // stable identity: the forms call it from an effect
  const reportConstraintPending = useCallback(
    (_toolName: string, isFormPending: boolean) => setConstraintPending(isFormPending),
    [],
  )

  return (
    <section className={`card ${isAllowed ? 'card-allowed' : ''}`}>
      <label className="checkbox tool-title">
        <input
          type="checkbox"
          checked={isAllowed}
          onChange={(event) => onChange(event.target.checked ? [] : null)}
        />
        <code>{tool.name}</code>
      </label>
      {tool.description && <p className="muted">{tool.description}</p>}

      {isAllowed && (
        <>
          {constraints.length === 0 ? (
            <p className="muted">Allowed with any arguments.</p>
          ) : (
            <ul className="constraint-list">
              {constraints.map((constraint, index) => (
                <li key={index}>
                  <code>{describeConstraint(constraint)}</code>
                  <button
                    type="button"
                    className="link"
                    onClick={() => onChange(constraints.filter((_, i) => i !== index))}
                  >
                    remove
                  </button>
                </li>
              ))}
            </ul>
          )}
          <AddConstraintForm
            tool={tool}
            onAdd={(constraint) => onChange([...constraints, constraint])}
            onPendingChange={reportConstraintPending}
          />
          {!hasCallLimit && (
            <CallLimitForm
              onAdd={(constraint) => onChange([...constraints, constraint])}
              onPendingChange={setCallLimitPending}
            />
          )}
        </>
      )}
    </section>
  )
}
