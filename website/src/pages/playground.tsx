// The playground page: grant, narrow and call with the Rust core run in the
// browser (WebAssembly), and a token inspector. The core loads after the
// page renders, in the browser only.

import Heading from '@theme/Heading';
import Layout from '@theme/Layout';
import clsx from 'clsx';
import {useEffect, useState, type ReactNode} from 'react';

import {loadCore, type Core} from '../playground/core';
import Inspector from '../playground/Inspector';
import Playground from '../playground/Playground';
import styles from '../playground/styles.module.css';

const DESCRIPTION =
  'Grant, narrow and call MCP tools with Leastward tokens, in the browser: ' +
  'the Rust core compiled to WebAssembly.';

const TAB_LIST = [
  {value: 'playground', label: 'Grant, narrow, call'},
  {value: 'inspector', label: 'Token inspector'},
];

export default function PlaygroundPage(): ReactNode {
  const [core, setCore] = useState<Core | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tab, setTab] = useState('playground');
  const [inspected, setInspected] = useState({token: '', publicKey: '', withSchemas: true});

  useEffect(() => {
    loadCore().then(setCore, (reason: unknown) => setError(String(reason)));
  }, []);

  let content: ReactNode;
  if (error !== null) {
    content = <div className="alert alert--danger">The core did not load: {error}</div>;
  } else if (core === null) {
    content = <p>Loading the core…</p>;
  } else {
    content = (
      <>
        <ul className="tabs" role="tablist">
          {TAB_LIST.map(({value, label}) => (
            <li
              key={value}
              role="tab"
              tabIndex={0}
              aria-selected={tab === value}
              className={clsx('tabs__item', tab === value && 'tabs__item--active')}
              onClick={() => setTab(value)}
              onKeyDown={(event) => event.key === 'Enter' && setTab(value)}>
              {label}
            </li>
          ))}
        </ul>
        {/* both stay mounted, so switching keeps what was typed */}
        <div hidden={tab !== 'playground'}>
          <Playground
            core={core}
            onInspect={(token, publicKey) => {
              setInspected((previous) => ({...previous, token, publicKey}));
              setTab('inspector');
            }}
          />
        </div>
        <div hidden={tab !== 'inspector'}>
          <Inspector
            core={core}
            {...inspected}
            onChange={(change) => setInspected((previous) => ({...previous, ...change}))}
          />
        </div>
      </>
    );
  }

  return (
    <Layout title="Playground" description={DESCRIPTION}>
      <main className="container margin-vert--lg">
        <Heading as="h1">Playground</Heading>
        <p className={styles.lead}>
          Everything below runs in your browser: the Rust core, compiled to WebAssembly, compiles
          the policies, signs and narrows the token, and decides on each call as a gateway or an
          MCP server would. The refusals are the messages a model receives.
        </p>
        {content}
      </main>
    </Layout>
  );
}
