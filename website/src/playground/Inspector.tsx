// The token inspector: any Leastward token, compressed or in base64, read
// block by block, with what the decompiler recognizes in each statement,
// read against the notes server's schemas (the playground's tools). The
// signature is checked only against a public key given here.

import clsx from 'clsx';
import {useMemo, useState, type ReactNode} from 'react';

import {inspect, isError, type Core, type RecognizedCheck} from './core';
import {formatArguments} from './format';
import {SCHEMA_LIST} from './scenario';
import styles from './styles.module.css';

const SIGNATURE_TEXT = {
  valid: 'valid for this key',
  invalid: 'not valid for this key',
  not_checked: 'not checked (no public key)',
};

// The facts a compiler writes, which the decompiler leaves aside.
function describeFact(source: string): string | null {
  if (source.startsWith('lw:compiler(')) {
    return 'compiler version';
  }
  if (source.startsWith('right(')) {
    return 'right to a tool';
  }
  if (source.startsWith('user(')) {
    return 'user';
  }
  return null;
}

// Where a check applies: the tool, then the argument path.
function getTarget(recognized: RecognizedCheck): string {
  const path = recognized.path ? ` › ${recognized.path.text}` : '';
  return `${recognized.tool ?? ''}${path}`;
}

function describeCheck(recognized: RecognizedCheck): ReactNode {
  switch (recognized.kind) {
    case 'constraint':
    case 'budget': {
      const {type, path, ...parameters} = recognized.constraint ?? {};
      const hasParameters = Object.keys(parameters).length > 0;
      return (
        <>
          <code>{getTarget(recognized)}</code> {String(type)}
          {hasParameters && (
            <>
              {' '}
              <code>{formatArguments(parameters)}</code>
            </>
          )}
        </>
      );
    }
    case 'schema_binding':
      return (
        <>
          tools allowed, each bound to its schema hash:{' '}
          <code>{recognized.bindings?.map((binding) => binding.tool).join(', ')}</code>
        </>
      );
    case 'required_argument':
    case 'required_array':
      return (
        <>
          <code>{getTarget(recognized)}</code> must be present
        </>
      );
    default:
      return null;
  }
}

export default function Inspector({
  core,
  token,
  publicKey,
  onChange,
}: {
  core: Core;
  token: string;
  publicKey: string;
  onChange: (change: {token?: string; publicKey?: string}) => void;
}): ReactNode {
  // the token on one line until the field is focused
  const [isTokenOpen, setIsTokenOpen] = useState(false);
  const answer = useMemo(() => {
    if (token.trim() === '') {
      return undefined;
    }
    return inspect(core, {
      token,
      public_key: publicKey,
      schemas: SCHEMA_LIST,
    });
  }, [core, token, publicKey]);

  return (
    <div className={styles.playground}>
      <p>
        Paste a Leastward token, compressed (<code>leastward-deflate-2.…</code>) or in base64.
        Nothing leaves the page: the token is read by the Rust core, compiled to WebAssembly.
      </p>
      <div className={styles.inspectorTop}>
        <div className={styles.fieldGrid}>
          <label htmlFor="inspector-token" className={styles.fieldLabel}>
            Leastward
            <br />
            token
          </label>
          <textarea
            id="inspector-token"
            className={clsx(styles.editor, !isTokenOpen && styles.collapsed)}
            spellCheck={false}
            rows={isTokenOpen ? 5 : 1}
            wrap={isTokenOpen ? 'soft' : 'off'}
            value={token}
            onFocus={() => setIsTokenOpen(true)}
            onBlur={() => setIsTokenOpen(false)}
            onChange={(event) => onChange({token: event.target.value})}
          />
          <label htmlFor="inspector-key" className={styles.fieldLabel}>
            Root
            <br />
            public key
          </label>
          <input
            id="inspector-key"
            className={styles.editor}
            spellCheck={false}
            placeholder="ed25519/…"
            value={publicKey}
            onChange={(event) => onChange({publicKey: event.target.value})}
          />
        </div>
        {answer !== undefined && !isError(answer) && (
          <table className={styles.summary}>
            <tbody>
              <tr>
                <th>Form</th>
                <td>
                  {answer.form}, {answer.text_length} characters, {answer.bytes} bytes
                </td>
              </tr>
              <tr>
                <th>Signature</th>
                <td>
                  <span
                    className={clsx(
                      'badge',
                      answer.signature === 'valid' && 'badge--success',
                      answer.signature === 'invalid' && 'badge--danger',
                      answer.signature === 'not_checked' && 'badge--secondary',
                    )}>
                    {SIGNATURE_TEXT[answer.signature]}
                  </span>
                </td>
              </tr>
              <tr>
                <th>Root key id</th>
                <td>{answer.root_key_id ?? 'none'}</td>
              </tr>
            </tbody>
          </table>
        )}
      </div>

      {answer !== undefined && isError(answer) && (
        <div className="alert alert--danger">{answer.error.message}</div>
      )}
      {answer !== undefined && !isError(answer) && (
        <>
          {answer.blocks.map((block) => (
            <div key={block.index} className={styles.block}>
              <h3>
                {block.index === 0 ? 'Authority block' : `Block ${block.index}`}{' '}
                <small className={styles.note}>
                  revocation id <code>{answer.revocation_ids[block.index]?.slice(0, 16)}…</code>
                </small>
              </h3>
              <ul className={styles.statementList}>
                {block.statements.map((statement, index) => {
                  const fact = describeFact(statement.source);
                  const kind = statement.recognized?.kind ?? (fact === null ? 'other' : 'fact');
                  return (
                    <li key={index}>
                      <span
                        className={clsx(
                          'badge',
                          kind === 'other' ? 'badge--warning' : 'badge--primary',
                        )}>
                        {kind}
                      </span>{' '}
                      {statement.recognized ? describeCheck(statement.recognized) : fact}
                      <pre className={styles.source}>{statement.source}</pre>
                    </li>
                  );
                })}
              </ul>
            </div>
          ))}
        </>
      )}
    </div>
  );
}
