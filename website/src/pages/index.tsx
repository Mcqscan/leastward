// Landing page: the README's opening (tagline, workflow diagram, the three
// roles) with links into the documentation and to the reference architecture
// (PDF).

import Link from '@docusaurus/Link';
import useBaseUrl from '@docusaurus/useBaseUrl';
import useDocusaurusContext from '@docusaurus/useDocusaurusContext';
import Heading from '@theme/Heading';
import Layout from '@theme/Layout';
import ThemedImage from '@theme/ThemedImage';
import type {ReactNode} from 'react';

import site from '../../site.json';
import styles from './index.module.css';

const HERO_ALT =
  'An issuer signs a Biscuit token granting tool query_orders on the orders server, with ' +
  'status in {open, shipped} and amount at most 100; the agent narrows it offline to amount ' +
  'at most 20; the sub-agent calls query_orders with amount 50; the MCP server refuses it and ' +
  'the LLM gets the reason: attenuation block 1: `amount` = 50 is not at most 20.';

const ROLE_LIST = [
  {
    title: 'Issuer',
    text:
      'Expresses fine-grained rights and constraints, typed by the tools’ input schemas, ' +
      'and signs them.',
  },
  {
    title: 'Agent',
    text:
      'Inspects them before attempting a call and, optionally, adds more constraints ' +
      'without calling the issuer.',
  },
  {
    title: 'MCP server or gateway',
    text:
      'Authorizes each tool call: checks that it is within the granted rights and ' +
      'satisfies the constraints.',
  },
];

export default function Home(): ReactNode {
  const {siteConfig} = useDocusaurusContext();

  return (
    <Layout description={siteConfig.tagline}>
      <header className={styles.hero}>
        <div className="container">
          <Heading as="h1" className={styles.title}>
            {siteConfig.title}
          </Heading>
          <p className={styles.tagline}>{siteConfig.tagline}</p>
          <div className={styles.buttons}>
            <Link className="button button--primary button--lg" to="/docs">
              Documentation
            </Link>
            <Link className="button button--primary button--lg" to="/playground">
              Playground
            </Link>
            <Link className="button button--primary button--lg" to="/docs#quickstart">
              Quickstart
            </Link>
            <Link
              className="button button--primary button--lg"
              to="/docs/profile/specification">
              Read the profile
            </Link>
            <Link className="button button--primary button--lg" href={site.architecturePdf}>
              Reference architecture (PDF)
            </Link>
          </div>
        </div>
      </header>

      <main className="container">
        <ThemedImage
          className={styles.diagram}
          alt={HERO_ALT}
          sources={{
            light: useBaseUrl('/repo/assets/readme/hero_light.svg'),
            dark: useBaseUrl('/repo/assets/readme/hero_dark.svg'),
          }}
        />

        <section className={styles.roleList}>
          {ROLE_LIST.map((role) => (
            <div key={role.title} className={styles.role}>
              <Heading as="h3">{role.title}</Heading>
              <p>{role.text}</p>
            </div>
          ))}
        </section>

        <p className={styles.closing}>
          Built on <Link href="https://www.biscuitsec.org/">Biscuit</Link>, an open token
          format with Datalog policies, providing offline attenuation and public-key
          verification.
        </p>
      </main>
    </Layout>
  );
}
