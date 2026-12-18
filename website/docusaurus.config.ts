// Docusaurus configuration of the Leastward site. The pages under docs/ are
// generated from the repository by scripts/prepare_docs.py; site.json holds
// the address and the repository, read by both, and the addresses of the
// reference architecture and the threat model (PDF), assets of the
// `architecture` and `threat-model` releases of the separate repository
// leastward-publications, replaced there without rebuilding the site.

import path from 'node:path';

import type * as Preset from '@docusaurus/preset-classic';
import type {Config, Plugin} from '@docusaurus/types';
import {themes as prismThemes} from 'prism-react-renderer';

import site from './site.json';

const blobUrl = `${site.repository}/blob/${site.branch}`;

// The playground's @leastward/core is linked from the TypeScript workspace:
// webpack resolves it to its real path, outside node_modules, where the
// site's Babel would compile the package's JavaScript again, in loose mode,
// which spreads a Map as an array. Kept out of it, as a package in
// node_modules is.
function untranspiledCorePlugin(): Plugin {
  const packageDir = path.resolve(__dirname, '../typescript/leastward') + path.sep;
  return {
    name: 'untranspiled-leastward-core',
    configureWebpack(config) {
      const rule = config.module?.rules?.find(
        (candidate) =>
          typeof candidate === 'object' &&
          candidate !== null &&
          candidate.test instanceof RegExp &&
          candidate.test.test('index.js') &&
          typeof candidate.exclude === 'function',
      );
      if (typeof rule !== 'object' || rule === null || typeof rule.exclude !== 'function') {
        throw new Error('no JavaScript rule with an exclude function in the webpack config');
      }

      const exclude = rule.exclude;
      rule.exclude = (modulePath: string) => modulePath.startsWith(packageDir) || exclude(modulePath);
      return {};
    },
  };
}

const config: Config = {
  title: 'Leastward',
  tagline:
    'Fine-grained authorization for MCP tool calls, ' +
    'with capability tokens that delegation can only narrow.',
  favicon: 'repo/assets/logo/leastward_light.svg',

  url: site.url,
  baseUrl: site.baseUrl,
  trailingSlash: false,
  organizationName: 'Mcqscan',
  projectName: 'leastward',

  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',

  i18n: {
    defaultLocale: 'en',
    locales: ['en'],
  },

  markdown: {
    // .md files are CommonMark, as on GitHub; MDX only for .mdx
    format: 'detect',
    mermaid: true,
    hooks: {
      onBrokenMarkdownLinks: 'throw',
    },
  },

  themes: ['@docusaurus/theme-mermaid'],
  plugins: [untranspiledCorePlugin],

  presets: [
    [
      'classic',
      {
        docs: {
          sidebarPath: './sidebars.ts',
        },
        blog: false,
        theme: {
          customCss: './src/css/custom.css',
        },
      } satisfies Preset.Options,
    ],
  ],

  themeConfig: {
    colorMode: {
      respectPrefersColorScheme: true,
    },
    navbar: {
      title: 'Leastward',
      logo: {
        alt: 'Leastward',
        src: 'repo/assets/logo/leastward_light.svg',
        srcDark: 'repo/assets/logo/leastward_dark.svg',
      },
      items: [
        {type: 'docSidebar', sidebarId: 'docs', position: 'left', label: 'Docs'},
        {to: '/docs/profile/specification', position: 'left', label: 'Profile'},
        {to: '/playground', position: 'left', label: 'Playground'},
        {href: site.repository, position: 'right', label: 'GitHub'},
      ],
    },
    footer: {
      style: 'dark',
      links: [
        {label: 'Reference architecture (PDF)', href: site.architecturePdf},
        {label: 'Threat model (PDF)', href: site.threatModelPdf},
      ],
      copyright:
        `Code under the <a href="${blobUrl}/LICENSE">Apache License 2.0</a>, ` +
        `the profile under <a href="${blobUrl}/spec/LICENSE">CC BY 4.0</a>. ` +
        '"Leastward" is a trademark of MCQ SAS.',
    },
    prism: {
      theme: prismThemes.github,
      darkTheme: prismThemes.dracula,
      additionalLanguages: ['bash', 'toml', 'abnf'],
    },
  } satisfies Preset.ThemeConfig,
};

export default config;
