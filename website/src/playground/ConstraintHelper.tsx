// A helper under a policy editor: pick a tool, one of its arguments and a
// constraint type the core offers for it, and the constraint is added to
// the policies, with parameters to edit.

import {useMemo, useState, type ReactNode} from 'react';

import {getArgumentList, type Core} from './core';
import {formatPolicies, parseJson} from './format';
import {makeConstraint, SERVER, TOOL_LIST} from './scenario';
import styles from './styles.module.css';

const WHOLE_TOOL = '(whole tool)';

// The types that count across calls, marked in the list.
const BUDGET_TYPE_SET = new Set(['max_calls', 'total_at_most']);

export default function ConstraintHelper({
  core,
  text,
  onChange,
}: {
  core: Core;
  text: string;
  onChange: (text: string) => void;
}): ReactNode {
  const [tool, setTool] = useState(TOOL_LIST[0].name);
  const [pathText, setPathText] = useState('');
  const [type, setType] = useState('');

  const schema = TOOL_LIST.find((candidate) => candidate.name === tool)!.inputSchema;
  const argumentList = useMemo(() => getArgumentList(core, schema), [core, schema]);
  const argument = argumentList.find((candidate) => candidate.path.join('.') === pathText);
  const typeList = useMemo(() => {
    if (argument === undefined) {
      return ['max_calls'];
    }
    const suggested = argument.suggested_types.map((suggestion) => suggestion.type);
    const other = argument.constraint_types.filter((name) => !suggested.includes(name));
    return Array.from(new Set([...suggested, ...other]));
  }, [argument]);
  const chosenType = typeList.includes(type) ? type : typeList[0];

  function selectTool(name: string): void {
    setTool(name);
    setPathText('');
  }

  function add(): void {
    const parsed = parseJson(text);
    if (parsed.error !== undefined || !Array.isArray(parsed.value)) {
      return;
    }

    const policyList = parsed.value as Record<string, unknown>[];
    let policy = policyList.find((item) => item.server === SERVER && item.tool === tool);
    if (policy === undefined) {
      policy = {server: SERVER, tool};
      policyList.push(policy);
    }
    const isRequired =
      argument !== undefined &&
      argument.path.length === 1 &&
      (schema.required ?? []).includes(String(argument.path[0]));
    const constraint = makeConstraint(
      chosenType,
      argument?.path ?? null,
      argument?.kind === 'integer',
      isRequired,
    );
    policy.constraints = [...((policy.constraints as unknown[]) ?? []), constraint];
    onChange(formatPolicies(policyList));
  }

  return (
    <div className={styles.helper}>
      <span>Add</span>
      <select aria-label="Tool" value={tool} onChange={(event) => selectTool(event.target.value)}>
        {TOOL_LIST.map((candidate) => (
          <option key={candidate.name}>{candidate.name}</option>
        ))}
      </select>
      <select
        aria-label="Argument"
        value={pathText}
        onChange={(event) => setPathText(event.target.value)}>
        <option value="">{WHOLE_TOOL}</option>
        {argumentList.map((candidate) => (
          <option key={candidate.path.join('.')} value={candidate.path.join('.')}>
            {candidate.path.join('.')} ({candidate.kind})
          </option>
        ))}
      </select>
      <select
        aria-label="Constraint type"
        value={chosenType}
        onChange={(event) => setType(event.target.value)}>
        {typeList.map((name) => (
          <option key={name} value={name}>
            {BUDGET_TYPE_SET.has(name) ? `${name} (budget)` : name}
          </option>
        ))}
      </select>
      <button type="button" className="button button--sm button--secondary" onClick={add}>
        Add
      </button>
    </div>
  );
}
