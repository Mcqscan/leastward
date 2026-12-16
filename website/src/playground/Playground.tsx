// The playground's main view, in the order of a token's life: the issuer
// signs a grant, the agent narrows it with blocks of its own, and the MCP
// server lists its tools and decides on calls. Every token, block, listing
// and refusal comes from the Rust core, run in the page.

import CodeBlock from '@theme/CodeBlock';
import clsx from 'clsx';
import {useEffect, useMemo, useRef, useState, type ReactNode} from 'react';

import {CodeBlockExtraButtonsContext, CopyTextButton} from '../components/CodeBlockExtraButtons';
import ConstraintHelper from './ConstraintHelper';
import {
  attenuate,
  decide,
  grant,
  isError,
  list,
  type Core,
  type DecisionAnswer,
  type TokenAnswer,
} from './core';
import {describeOrigin, formatArguments, formatPolicies, parseJson} from './format';
import {
  DEFAULT_ARGUMENTS,
  EXAMPLE_CALL_LIST,
  GRANT_POLICIES,
  NARROWING_POLICIES,
  RESOURCE,
  SCHEMA_LIST,
  SERVER,
  TOOL_LIST,
} from './scenario';
import styles from './styles.module.css';

type Step = {token?: TokenAnswer; error?: string};

const KEY_TIP =
  'Made when the page loads, a new one at each reload. The inspector checks a token’s ' +
  'signature against it.';

let nextEntryId = 0;

type HistoryEntry = {
  id: number;
  tool: string;
  arguments: unknown;
  decision?: DecisionAnswer;
  error?: string;
};

// The token of each step: the grant, then one per narrowing block; a step
// after a failed one is not computed.
function computeChain(
  core: Core,
  grantText: string,
  blockTextList: string[],
  expiresAt: string,
  user: string,
): Step[] {
  const stepList: Step[] = [];
  const parsed = parseJson(grantText);
  if (parsed.error !== undefined) {
    return [{error: `JSON: ${parsed.error}`}];
  }

  const granted = grant(core, {
    policies: parsed.value,
    schemas: SCHEMA_LIST,
    resource: RESOURCE,
    user: user.trim() || undefined,
    expires_at: expiresAt ? new Date(expiresAt).toISOString() : undefined,
  });
  if (isError(granted)) {
    return [{error: granted.error.message}];
  }
  stepList.push({token: granted});

  let token = granted.token;
  for (const blockText of blockTextList) {
    const block = parseJson(blockText);
    if (block.error !== undefined) {
      stepList.push({error: `JSON: ${block.error}`});
      break;
    }
    const narrowed = attenuate(core, {
      token,
      policies: block.value,
      schemas: SCHEMA_LIST,
    });
    if (isError(narrowed)) {
      stepList.push({error: narrowed.error.message});
      break;
    }
    stepList.push({token: narrowed});
    token = narrowed.token;
  }
  return stepList;
}

// An hour from now, as a datetime-local input writes it (local time, to the
// minute). The playground mounts in the browser only, after the core loads.
function getDefaultExpiry(): string {
  const date = new Date(Date.now() + 60 * 60 * 1000);
  const pad = (value: number) => String(value).padStart(2, '0');
  return (
    `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}` +
    `T${pad(date.getHours())}:${pad(date.getMinutes())}`
  );
}

function PolicyEditor({
  value,
  onChange,
  label,
}: {
  value: string;
  onChange: (text: string) => void;
  label: string;
}): ReactNode {
  return (
    <textarea
      aria-label={label}
      className={styles.editor}
      spellCheck={false}
      wrap="off"
      value={value}
      rows={Math.min(20, Math.max(6, value.split('\n').length + 1))}
      onChange={(event) => onChange(event.target.value)}
    />
  );
}

function TokenSize({token}: {token: TokenAnswer}): ReactNode {
  return (
    <p className={styles.note}>
      {token.blocks.length === 1 ? 'Token' : `Token with ${token.blocks.length} blocks`}:{' '}
      {token.bytes} bytes, {token.compressed_length} characters compressed ({token.base64_length} in
      base64).
    </p>
  );
}

function StepOutput({step, index}: {step: Step | undefined; index: number}): ReactNode {
  if (step === undefined) {
    return <p className={styles.note}>Not compiled: an earlier step is refused.</p>;
  }
  if (step.error !== undefined) {
    return (
      <div className="alert alert--danger" role="alert">
        <strong>The compiler refuses this {index === 0 ? 'grant' : 'block'}:</strong> {step.error}
      </div>
    );
  }
  const token = step.token!;
  return (
    <>
      <CodeBlockExtraButtonsContext.Provider
        value={
          <CopyTextButton
            text={token.base64}
            label="base64"
            title={
              index === 0
                ? 'Copy the token, in base64'
                : `Copy the token up to block ${index}, in base64`
            }
          />
        }>
        <CodeBlock language="text">{token.blocks[index].trimEnd()}</CodeBlock>
      </CodeBlockExtraButtonsContext.Provider>
      <TokenSize token={token} />
    </>
  );
}

// One block of the token: its policies as written (Leastward) beside the
// Datalog the compiler makes of them (Biscuit).
function BlockCard({
  policies,
  datalog,
  actions,
}: {
  policies: ReactNode;
  datalog: ReactNode;
  actions?: ReactNode;
}): ReactNode {
  return (
    <div className={styles.blockCard}>
      <div className={styles.blockHeader}>
        <div className={styles.columnTitle}>Leastward</div>
        <div className={styles.columnTitle}>Biscuit</div>
      </div>
      <div className={styles.blockFrame}>
        <div className={styles.blockColumn}>{policies}</div>
        <div className={styles.blockColumn}>
          {datalog}
          {actions}
        </div>
      </div>
    </div>
  );
}

type ToolKey = {server: string; tool: string};

// The tools a block's policies name, or undefined when its text is not a
// list of policies.
function getToolList(text: string): ToolKey[] | undefined {
  const parsed = parseJson(text);
  if (!Array.isArray(parsed.value)) {
    return undefined;
  }
  return parsed.value.flatMap((policy) =>
    typeof policy === 'object' &&
    policy !== null &&
    typeof policy.server === 'string' &&
    typeof policy.tool === 'string'
      ? [{server: policy.server, tool: policy.tool}]
      : [],
  );
}

// For each holder's block, the tools the token allows before it that the
// block does not list, and so takes away: a block allows only what it names.
function getDroppedToolLists(grantText: string, blockTextList: string[]): ToolKey[][] {
  const keyOf = ({server, tool}: ToolKey) => JSON.stringify([server, tool]);
  let allowed = getToolList(grantText);
  return blockTextList.map((blockText) => {
    const listed = getToolList(blockText);
    if (allowed === undefined || listed === undefined) {
      allowed = undefined;
      return [];
    }
    const listedKeySet = new Set(listed.map(keyOf));
    const dropped = allowed.filter((tool) => !listedKeySet.has(keyOf(tool)));
    allowed = allowed.filter((tool) => listedKeySet.has(keyOf(tool)));
    return dropped;
  });
}

function DroppedToolHint({toolList}: {toolList: ToolKey[]}): ReactNode {
  if (toolList.length === 0) {
    return null;
  }
  const nameList = toolList.map(({tool}) => tool);
  const snippet = toolList.map(
    ({server, tool}) => `{"server": ${JSON.stringify(server)}, "tool": ${JSON.stringify(tool)}}`,
  );
  return (
    <div className={styles.hint}>
      <p>
        {nameList.map((name, index) => (
          <span key={name}>
            {index > 0 && ', '}
            <code>{name}</code>
          </span>
        ))}{' '}
        {nameList.length === 1 ? 'is' : 'are'} allowed before this block but not listed in it, so
        the block takes {nameList.length === 1 ? 'it' : 'them'} away. To keep{' '}
        {nameList.length === 1 ? 'it' : 'them'} as granted, add:
      </p>
      <CodeBlock language="json">{snippet.join(',\n')}</CodeBlock>
    </div>
  );
}

function Decision({entry}: {entry: HistoryEntry}): ReactNode {
  const {decision} = entry;
  const call = (
    <code>
      {entry.tool}({formatArguments(entry.arguments)})
    </code>
  );
  if (decision === undefined) {
    return (
      <div className={clsx(styles.decision, styles.warned)}>
        {call}: {entry.error}
      </div>
    );
  }

  if (decision.allowed) {
    return (
      <div className={clsx(styles.decision, styles.allowed)}>
        <div className={styles.verdict}>
          <strong>Allowed</strong> {call}
        </div>
        {decision.budgets.map((budget) => (
          <div key={`${budget.block}-${budget.path?.text ?? 'calls'}`} className={styles.note}>
            Budget of {describeOrigin(budget.block)}:{' '}
            {budget.path === null ? 'calls' : <code>{budget.path.text}</code>}{' '}
            {budget.spent + budget.amount} of {budget.limit} spent.
          </div>
        ))}
      </div>
    );
  }

  return (
    <div className={clsx(styles.decision, styles.refused)}>
      <div className={styles.verdict}>
        <strong>Refused</strong> {call} <span className={styles.cause}>{decision.cause}</span>
      </div>
      {decision.reason === null ? (
        <p className={styles.reason}>
          Answered as an unknown tool: the token does not list it, so the agent does not learn it
          exists.
        </p>
      ) : (
        <p className={styles.reason}>{decision.reason}</p>
      )}
    </div>
  );
}

export default function Playground({
  core,
  onInspect,
}: {
  core: Core;
  onInspect: (token: string, publicKey: string) => void;
}): ReactNode {
  // the step whose tools/list the modal shows
  const [listingStep, setListingStep] = useState<number | null>(null);
  const listingDialog = useRef<HTMLDialogElement>(null);
  const [grantText, setGrantText] = useState(formatPolicies(GRANT_POLICIES));
  const [blockTextList, setBlockTextList] = useState([formatPolicies(NARROWING_POLICIES)]);
  const [expiresAt, setExpiresAt] = useState(getDefaultExpiry);
  const [user, setUser] = useState('alice');
  const [tool, setTool] = useState('notes_share');
  const [argumentText, setArgumentText] = useState(JSON.stringify(DEFAULT_ARGUMENTS.notes_share));
  const [historyList, setHistoryList] = useState<HistoryEntry[]>([]);
  const publicKey = useMemo(() => core.playground.public_key(), [core]);

  useEffect(() => {
    const dialog = listingDialog.current;
    const open = listingStep !== null;
    if (dialog && open !== dialog.open) {
      if (open) {
        dialog.showModal();
      } else {
        dialog.close();
      }
    }
  }, [listingStep]);

  const chain = useMemo(
    () => computeChain(core, grantText, blockTextList, expiresAt, user),
    [core, grantText, blockTextList, expiresAt, user],
  );
  const droppedToolLists = useMemo(
    () => getDroppedToolLists(grantText, blockTextList),
    [grantText, blockTextList],
  );
  const lastToken = chain.length === blockTextList.length + 1 ? chain.at(-1)?.token : undefined;
  // budget declarations, as the compiler writes them
  const hasBudget = lastToken?.blocks.some((block) => block.includes('lw:budget(')) ?? false;

  // a new chain is a new token: its budgets start again
  useEffect(() => {
    core.playground.reset_ledger();
    setHistoryList([]);
  }, [core, chain]);

  const listingToken = listingStep === null ? undefined : chain[listingStep]?.token;
  const listing = useMemo(() => {
    if (listingToken === undefined) {
      return undefined;
    }
    const answer = list(core, {
      token: listingToken.token,
      server: SERVER,
      tools: TOOL_LIST,
      resource: RESOURCE,
    });
    return isError(answer) ? undefined : answer.tools;
  }, [core, listingToken]);

  // buttons under a block's Datalog, acting on the token up to and including it
  function stepActions(step: number): ReactNode {
    const stepToken = chain[step]?.token;
    if (stepToken === undefined) {
      return null;
    }
    return (
      <div className={styles.blockActions}>
        <button type="button" className={styles.quiet} onClick={() => setListingStep(step)}>
          What the agent sees
        </button>
        <button
          type="button"
          className={styles.quiet}
          title="Open the token up to this block in the inspector"
          onClick={() => onInspect(stepToken.token, publicKey)}>
          <svg
            className={styles.icon}
            viewBox="0 0 16 16"
            width="14"
            height="14"
            aria-hidden="true"
            focusable="false">
            <circle cx="6.5" cy="6.5" r="4.5" fill="none" stroke="currentColor" strokeWidth="1.6" />
            <line
              x1="10"
              y1="10"
              x2="14.5"
              y2="14.5"
              stroke="currentColor"
              strokeWidth="1.6"
              strokeLinecap="round"
            />
          </svg>
          Inspect
        </button>
      </div>
    );
  }

  function runCall(callTool: string, callArguments: unknown): void {
    if (lastToken === undefined) {
      return;
    }
    const schema = TOOL_LIST.find((candidate) => candidate.name === callTool)?.inputSchema;
    const answer = decide(core, {
      token: lastToken.token,
      server: SERVER,
      tool: callTool,
      arguments: callArguments,
      schema: schema ?? null,
      resource: RESOURCE,
      spend: true,
    });
    const entry: HistoryEntry = isError(answer)
      ? {
          id: nextEntryId++,
          tool: callTool,
          arguments: callArguments,
          error: answer.error.message,
        }
      : {
          id: nextEntryId++,
          tool: callTool,
          arguments: callArguments,
          decision: answer,
        };
    setHistoryList([entry]);
  }

  function callFromEditor(): void {
    const parsed = parseJson(argumentText);
    if (parsed.error !== undefined) {
      setHistoryList([
        {
          id: nextEntryId++,
          tool,
          arguments: argumentText,
          error: `JSON: ${parsed.error}`,
        },
      ]);
      return;
    }
    runCall(tool, parsed.value);
  }

  function selectTool(name: string): void {
    setTool(name);
    setArgumentText(JSON.stringify(DEFAULT_ARGUMENTS[name] ?? {}));
  }

  return (
    <div className={styles.playground}>
      <section className={styles.step}>
        <h2>1. Authority block</h2>
        <p>
          The policies of the grant, in the profile’s JSON form, for the demo’s notes server. The
          compiler types each constraint by the tool’s input schema and refuses one that does not
          fit. The token is signed with a key made in this page.
        </p>
        <BlockCard
          policies={
            <>
              <PolicyEditor label="Grant policies" value={grantText} onChange={setGrantText} />
              <ConstraintHelper core={core} text={grantText} onChange={setGrantText} />
              <div className={styles.fieldRow}>
                <label>
                  User <input value={user} onChange={(event) => setUser(event.target.value)} />
                </label>
                <label>
                  Expires{' '}
                  <input
                    type="datetime-local"
                    value={expiresAt}
                    onChange={(event) => setExpiresAt(event.target.value)}
                  />
                </label>
              </div>
              <div className={clsx(styles.fieldRow, styles.keyRow)}>
                Signed with the root key
                <code className={styles.keyText} title={publicKey}>{publicKey.slice(0, publicKey.indexOf('/') + 9)}…</code>
                <CopyTextButton
                  text={publicKey}
                  label="Copy"
                  title="Copy the root public key"
                  className={styles.quiet}
                />
                <span className={styles.info} tabIndex={0} aria-label={KEY_TIP} data-tip={KEY_TIP}>
                  i
                </span>
              </div>
            </>
          }
          datalog={<StepOutput step={chain[0]} index={0} />}
          actions={stepActions(0)}
        />
      </section>

      <section className={styles.step}>
        <h2>2. Holders’ blocks</h2>
        <p>
          Anyone holding the token can append a block that narrows it further, offline, without the
          issuer: a tool without a policy in the block is no longer allowed. No block can widen what
          an earlier one allows.
        </p>
        {blockTextList.map((blockText, index) => (
          <BlockCard
            key={index}
            policies={
              <>
                <PolicyEditor
                  label={`Narrowing block ${index + 1}`}
                  value={blockText}
                  onChange={(text) =>
                    setBlockTextList((previous) =>
                      previous.map((item, itemIndex) => (itemIndex === index ? text : item)),
                    )
                  }
                />
                <ConstraintHelper
                  core={core}
                  text={blockText}
                  onChange={(text) =>
                    setBlockTextList((previous) =>
                      previous.map((item, itemIndex) => (itemIndex === index ? text : item)),
                    )
                  }
                />
                <DroppedToolHint toolList={droppedToolLists[index]} />
              </>
            }
            datalog={<StepOutput step={chain[index + 1]} index={index + 1} />}
            actions={stepActions(index + 1)}
          />
        ))}
        {/* blocks come off the end, as a token's blocks can only be appended */}
        <div className={styles.buttonRow}>
          {blockTextList.length > 0 && (
            <button
              type="button"
              className={clsx(styles.quiet, styles.removeButton)}
              onClick={() => setBlockTextList((previous) => previous.slice(0, -1))}>
              Remove block {blockTextList.length}
            </button>
          )}
          <button
            type="button"
            className={clsx(styles.quiet, styles.addButton)}
            onClick={() => setBlockTextList((previous) => [...previous, '[\n]'])}>
            {blockTextList.length === 0 ? 'Add a narrowing block' : 'Add another block'}
          </button>
        </div>
      </section>

      <section className={styles.step}>
        <h2>3. The MCP server decides</h2>
        {lastToken === undefined ? (
          <p className={styles.note}>No token: fix the refused step above.</p>
        ) : (
          <div className={styles.columns}>
            <div>
              <div className={styles.callGrid}>
                <div className={styles.callLabel}>
                  Preset
                  <br />
                  calls
                </div>
                <div className={styles.exampleList}>
                  {EXAMPLE_CALL_LIST.map((example) => (
                    <button
                      key={example.label}
                      type="button"
                      className={clsx(styles.quiet, styles.preset)}
                      onClick={() => {
                        setTool(example.tool);
                        setArgumentText(JSON.stringify(example.arguments));
                        runCall(example.tool, example.arguments);
                      }}>
                      {example.label}
                    </button>
                  ))}
                </div>
                <div className={styles.callLabel}>Custom</div>
                <div className={styles.customCall}>
                  <select
                    aria-label="Tool"
                    value={tool}
                    onChange={(event) => selectTool(event.target.value)}>
                    {TOOL_LIST.map((candidate) => (
                      <option key={candidate.name}>{candidate.name}</option>
                    ))}
                  </select>
                  <input
                    aria-label="Arguments"
                    className={styles.argumentInput}
                    spellCheck={false}
                    value={argumentText}
                    onChange={(event) => setArgumentText(event.target.value)}
                    onKeyDown={(event) => event.key === 'Enter' && callFromEditor()}
                  />
                  <button type="button" className={styles.callButton} onClick={callFromEditor}>
                    Call
                  </button>
                </div>
              </div>
            </div>
            <div>
              <h3>Console</h3>
              {historyList.length === 0 && (
                <p className={styles.note}>The decision on the last call appears here.</p>
              )}
              {hasBudget && (
                <button
                  type="button"
                  className={styles.quiet}
                  onClick={() => {
                    core.playground.reset_ledger();
                    setHistoryList([]);
                  }}>
                  Reset the budgets
                </button>
              )}
              {historyList.map((entry) => (
                <Decision key={entry.id} entry={entry} />
              ))}
            </div>
          </div>
        )}
        <dialog
          ref={listingDialog}
          className={styles.modal}
          onClose={() => setListingStep(null)}
          onClick={(event) => event.target === event.currentTarget && setListingStep(null)}>
          <div className={styles.modalHeader}>
            <h3>
              What the agent sees in tools/list,{' '}
              {listingStep === 0 ? 'authority block' : `up to block ${listingStep}`}
            </h3>
            <button type="button" className={styles.quiet} onClick={() => setListingStep(null)}>
              Close
            </button>
          </div>
          <p className={styles.note}>
            Tools the token does not allow are hidden; the others carry the token’s limits in their
            description.
          </p>
          <ul className={styles.toolList}>
            {listing?.map((listed) => (
              <li key={listed.name} className={clsx(!listed.listed && styles.hidden)}>
                <code>{listed.name}</code>{' '}
                {listed.listed ? (
                  <pre className={styles.description}>{String(listed.tool?.description ?? '')}</pre>
                ) : (
                  <span className={styles.cause}>hidden</span>
                )}
              </li>
            ))}
          </ul>
        </dialog>
      </section>
    </div>
  );
}
