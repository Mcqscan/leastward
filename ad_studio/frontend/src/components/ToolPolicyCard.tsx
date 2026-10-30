/**
 * Intention:
 *   Card for one tool the user is granted: allow or disallow it for the
 *   client (caveat block of the issued token), and when allowed, list its
 *   constraints (removable) and offer the form to add more.
 *
 * Implementation details:
 *   - stateless: the policy (or null when the tool is not allowed) lives in
 *     the parent and changes go through `onChange`.
 *   - disallowing a tool drops its constraints.
 *   - `onPendingChange` is passed to the form: it tells the parent whether
 *     the form holds values not added yet.
 *
 * Usage tips:
 *   <ToolPolicyCard tool={tool} constraints={list | null} onChange={...}
 *                   onPendingChange={...} />
 */

import type { Constraint, Tool } from '../api'
import { describeConstraint } from '../constraints'
import { AddConstraintForm } from './AddConstraintForm'

interface Props {
  tool: Tool
  // null: the tool is not allowed by the caveat block
  constraints: Constraint[] | null
  onChange: (constraints: Constraint[] | null) => void
  onPendingChange: (toolName: string, isPending: boolean) => void
}

export function ToolPolicyCard({ tool, constraints, onChange, onPendingChange }: Props) {
  const isAllowed = constraints !== null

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
            onPendingChange={onPendingChange}
          />
        </>
      )}
    </section>
  )
}
