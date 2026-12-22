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
        'Enterprise runtime security & cryptographic lineage for Python AI agents. Pure-Rust policy kernel (Cedar 4.15 + Stage 1B invariants), signed manifests (EdDSA/ES256), and SQLite WAL / PostgreSQL 14+ Merkle DAGs.',
      customCss: ['./src/styles/theme.css'],
      components: {
        SocialIcons: './src/components/StarlightSocialIcons.astro',
      },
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
          label: 'Developer Guides',
          items: [
            {
              label: 'Core Workflow',
              items: [
                { label: '1. Getting Started', slug: 'guides/getting-started' },
                { label: '2. Guarding Tools & Responses', slug: 'guides/guarding-tools-and-responses' },
                { label: '3. Signed Manifests & TrustBundles', slug: 'guides/manifests-and-trust-bundles' },
                { label: '4. Writing Cedar 4.15 Policies', slug: 'guides/writing-cedar-policies' },
                { label: '5. Stage 1B Invariants & Approvals', slug: 'guides/stage-1b-invariants' },
              ],
            },
            {
              label: 'Integrations & Multi-Agent',
              items: [
                { label: 'Framework Adapters Overview', slug: 'guides/framework-adapters' },
                { label: 'HTTPX SSRF-Safe Egress', slug: 'guides/httpx-egress' },
                { label: 'FastAPI Services & PoP Handoff', slug: 'guides/fastapi-services' },
                { label: 'LangGraph & DeepAgents', slug: 'guides/langgraph-and-deepagents' },
                { label: 'FastMCP & MCP v2', slug: 'guides/mcp-v2' },
                { label: 'Subagents & Quarantined Returns', slug: 'guides/subagents-and-lineage' },
              ],
            },
            {
              label: 'Production, CI & Operations',
              items: [
                { label: 'Shadow Mode, Rollout & Revocation', slug: 'guides/production-rollout' },
                { label: 'Auditing, CI Gates & Forensics', slug: 'guides/auditing-and-forensics' },
                { label: 'Choosing a Store (SQLite vs. PostgreSQL)', slug: 'guides/choosing-a-store' },
                { label: 'SQLite Ledger Operations', slug: 'guides/sqlite-ledger-operations' },
                { label: 'PostgreSQL Stateless Deployments', slug: 'guides/postgres-deployments' },
                { label: 'Bundled Agent Skills', slug: 'guides/agent-skills' },
                { label: 'Examples Catalog', slug: 'guides/examples' },
              ],
            },
          ],
        },
        {
          label: 'Examples',
          items: [
            { label: 'Examples Overview', slug: 'examples/overview' },
            {
              label: 'Concept Snippets',
              items: [
                { label: 'Minimal Quickstart', slug: 'examples/minimal-quickstart' },
                { label: 'Cedar Forbid Override', slug: 'examples/cedar-forbid-override' },
                { label: 'Two-Phase Geo Zone Barrier', slug: 'examples/two-phase-zone-barrier' },
                { label: 'Break-Glass v2.0 Approvals', slug: 'examples/break-glass-approval' },
                { label: 'Quarantined Subagent Return', slug: 'examples/quarantined-subagent-return' },
                { label: 'FastAPI Service & PoP Handoff', slug: 'examples/fastapi-service' },
                { label: 'LangGraph Parallel Fan-Out', slug: 'examples/langgraph-fanout' },
                { label: 'MCP v2 Server & Client Proofs', slug: 'examples/mcp-server' },
                { label: 'Shadow Mode, Epoch Rollout & Revocation', slug: 'examples/shadow-to-enforce-rollout' },
                { label: 'CI Policy Check, Audits & Skills', slug: 'examples/ci-audit-and-policy-check' },
                { label: 'SQLite Ledger Lifecycle & SIEM', slug: 'examples/sqlite-ledger-lifecycle' },
              ],
            },
            {
              label: 'End-to-End Applications',
              items: [
                { label: 'Enterprise Research Agent (E2E)', slug: 'examples/research-agent' },
                { label: 'Enterprise DevSecOps Agent (E2E)', slug: 'examples/devsecops-agent' },
                { label: 'PostgreSQL 17 Workbench (E2E)', slug: 'examples/postgres-workbench' },
              ],
            },
          ],
        },
        {
          label: 'API Reference',
          items: [
            { label: 'Python SDK (kest_runtime)', slug: 'reference/python-sdk' },
            { label: 'Framework Adapters', slug: 'reference/adapters' },
            { label: 'Rust Kernel FFI (kest_kernel)', slug: 'reference/rust-kernel-ffi' },
            { label: 'Manifest JSON Schema (v2.0)', slug: 'reference/manifest-schema' },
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
        {
          label: 'Engineering Blog',
          collapsed: true,
          items: [
            { label: 'All Articles', link: '/blog/' },
            { label: 'Kest v2.2 Walkthrough (Part 1): Configuring manifest.json, Policies, and Tools', link: '/blog/kest-v2-guide-part-1-manifest-policies-and-tools/' },
            { label: 'Kest v2.2 Walkthrough (Part 2): 16 Live Security Turns in One PostgreSQL Session', link: '/blog/kest-v2-guide-part-2-live-16-turn-demo/' },
            { label: 'Anatomy of a Hardened DevSecOps Agent', link: '/blog/anatomy-of-a-hardened-devsecops-agent/' },
            { label: 'Anatomy of a Hardened Research Agent', link: '/blog/anatomy-of-a-hardened-research-agent/' },
            { label: 'Defeating the Lethal Trifecta at Runtime', link: '/blog/defeating-the-lethal-trifecta-at-runtime/' },
            { label: 'Hardening MCP & Multi-Agent Handoffs', link: '/blog/hardening-mcp-and-multi-agent-handoffs/' },
            { label: 'Tamper-Evident Forensics with Merkle DAGs', link: '/blog/tamper-evident-agent-forensics-merkle-dags/' },
            { label: 'Why We Built a Zero-IO Rust Kernel', link: '/blog/why-we-built-a-zero-io-rust-kernel/' },
          ],
        },
      ],
    }),
    sitemap(),
  ],
});
