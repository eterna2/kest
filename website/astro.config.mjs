import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import sitemap from '@astrojs/sitemap';

export default defineConfig({
  site: 'https://kest.sh',
  ...(process.env.ASTRO_BASE ? { base: process.env.ASTRO_BASE } : {}),
  integrations: [
    starlight({
      title: 'kest',
      favicon: '/favicon.svg',
      logo: {
        light: './src/assets/kest-logo-light.svg',
        dark: './src/assets/kest-logo-dark.svg',
        alt: 'kest',
      },
      description:
        'Enterprise runtime security & cryptographic lineage for Python AI agents. Pure-Rust policy kernel (Cedar 4.15 + Stage 1B invariants), signed manifests (EdDSA/ES256), and SQLite WAL Merkle DAGs.',
      customCss: ['./src/styles/theme.css'],
      social: [
        { icon: 'github', label: 'GitHub', href: 'https://github.com/eterna2/kest' },
      ],
      head: [
        {
          tag: 'link',
          attrs: { rel: 'preconnect', href: 'https://fonts.googleapis.com' },
        },
        {
          tag: 'link',
          attrs: {
            rel: 'preconnect',
            href: 'https://fonts.gstatic.com',
            crossorigin: '',
          },
        },
        {
          tag: 'link',
          attrs: {
            rel: 'stylesheet',
            href: 'https://fonts.googleapis.com/css2?family=DM+Sans:ital,opsz,wght@0,9..40,400..700;1,9..40,400..600&family=Instrument+Serif:ital@0;1&family=JetBrains+Mono:wght@400..700&display=swap',
          },
        },
        {
          tag: 'link',
          attrs: {
            rel: 'alternate',
            type: 'application/rss+xml',
            title: 'Kest Engineering Blog',
            href: '/blog/rss.xml',
          },
        },
      ],
      sidebar: [
        {
          label: 'Guides',
          items: [
            { label: 'Getting Started', slug: 'guides/getting-started' },
            { label: 'Signed Manifests & TrustBundles', slug: 'guides/manifests-and-trust-bundles' },
            { label: 'Writing Cedar 4.15 Policies', slug: 'guides/writing-cedar-policies' },
            { label: 'Stage 1B Security Invariants', slug: 'guides/stage-1b-invariants' },
            { label: 'Framework Adapters', slug: 'guides/framework-adapters' },
            { label: 'Subagents & Cross-Hop Lineage', slug: 'guides/subagents-and-lineage' },
            { label: 'Auditing & Offline Forensics', slug: 'guides/auditing-and-forensics' },
            { label: 'Bundled Agent Skills', slug: 'guides/agent-skills' },
            { label: 'End-to-End Examples', slug: 'guides/examples' },
          ],
        },
        {
          label: 'Examples',
          items: [
            { label: 'Examples Overview', slug: 'examples/overview' },
            { label: 'Minimal Quickstart', slug: 'examples/minimal-quickstart' },
            { label: 'FastAPI Service & PoP Handoff', slug: 'examples/fastapi-service' },
            { label: 'LangGraph Parallel Fan-Out', slug: 'examples/langgraph-fanout' },
            { label: 'MCP v2 Server & Client Proofs', slug: 'examples/mcp-server' },
            { label: 'Shadow Mode, Epoch Rollout & Revocation', slug: 'examples/shadow-to-enforce-rollout' },
            { label: 'Enterprise Research Agent (E2E)', slug: 'examples/research-agent' },
            { label: 'Enterprise DevSecOps Agent (E2E)', slug: 'examples/devsecops-agent' },
          ],
        },
        {
          label: 'API Reference',
          items: [
            { label: 'Python SDK (kest_runtime)', slug: 'reference/python-sdk' },
            { label: 'Framework Adapters', slug: 'reference/adapters' },
            { label: 'Rust Kernel FFI (kest_kernel)', slug: 'reference/rust-kernel-ffi' },
            { label: 'Denial Codes (30 Variants)', slug: 'reference/denial-codes' },
            { label: 'kest CLI Reference', slug: 'reference/cli' },
          ],
        },
        {
          label: 'Architecture & Assurance',
          items: [
            { label: 'Kernel Architecture Overview', slug: 'architecture/overview' },
            { label: 'Normative Specification (v2.0)', slug: 'architecture/specification' },
            { label: 'User Journeys & BDD Scenarios', slug: 'architecture/user-journeys' },
            { label: 'Changelog', slug: 'architecture/changelog' },
          ],
        },
      ],
    }),
    sitemap(),
  ],
});
