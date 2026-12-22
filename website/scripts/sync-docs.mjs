import fs from 'node:fs';
import path from 'node:path';

const WEBSITE_ROOT = path.resolve(import.meta.dirname, '..');
const REPO_ROOT = path.resolve(WEBSITE_ROOT, '..');
const GITHUB_REPO = 'https://github.com/eterna2/kest';

function verifyVersionParity() {
  const pkgPath = path.join(WEBSITE_ROOT, 'package.json');
  const pyprojectPath = path.join(REPO_ROOT, 'pyproject.toml');
  if (!fs.existsSync(pyprojectPath)) {
    return;
  }
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const pyproject = normalizeLf(fs.readFileSync(pyprojectPath, 'utf8'));
  const sections = pyproject.split(/\n(?=\[)/);
  const projectSection = sections.find((s) => /^\[project\]\s*(?:\n|$)/.test(s));
  if (!projectSection) {
    throw new Error(`Could not find [project] section in ${pyprojectPath}`);
  }
  const versionMatch = projectSection.match(/^version\s*=\s*"([^"]+)"/m);
  if (!versionMatch) {
    throw new Error(`Could not find [project].version in ${pyprojectPath}`);
  }
  const repoVersion = versionMatch[1];
  if (pkg.version !== repoVersion) {
    throw new Error(
      `Website version mismatch: website/package.json has "${pkg.version}" but pyproject.toml has "${repoVersion}".`
    );
  }
  console.log(
    `Verified version parity: website/package.json (${pkg.version}) == pyproject.toml (${repoVersion})`
  );
}

verifyVersionParity();

function normalizeLf(text) {
  return text.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
}

function chooseFence(code) {
  let maxTicks = 2;
  for (const m of code.matchAll(/`{3,}/g)) {
    if (m[0].length > maxTicks) maxTicks = m[0].length;
  }
  return '`'.repeat(maxTicks + 1);
}

const INTERNAL_MAP = {
  'docs/designs/kest-v2-architecture.md': '/architecture/specification/',
  'docs/designs/kest-v2-user-journeys.md': '/architecture/user-journeys/',
  'CHANGELOG.md': '/architecture/changelog/',
  'examples/README.md': '/examples/overview/',
  'examples/snippets/minimal-quickstart/main.py': '/examples/minimal-quickstart/',
  'examples/snippets/cedar-forbid-override/main.py': '/examples/cedar-forbid-override/',
  'examples/snippets/two-phase-zone-barrier/main.py': '/examples/two-phase-zone-barrier/',
  'examples/snippets/break-glass-approval/main.py': '/examples/break-glass-approval/',
  'examples/snippets/quarantined-subagent-return/main.py': '/examples/quarantined-subagent-return/',
  'examples/snippets/fastapi-service/main.py': '/examples/fastapi-service/',
  'examples/snippets/langgraph-fanout/main.py': '/examples/langgraph-fanout/',
  'examples/snippets/mcp-server/main.py': '/examples/mcp-server/',
  'examples/snippets/shadow-to-enforce-rollout/main.py': '/examples/shadow-to-enforce-rollout/',
  'examples/snippets/ci-audit-and-policy-check/main.py': '/examples/ci-audit-and-policy-check/',
  'examples/snippets/sqlite-ledger-lifecycle/main.py': '/examples/sqlite-ledger-lifecycle/',
  'examples/end-to-end/research-agent/emulators.py': '/examples/research-agent/',
  'examples/end-to-end/research-agent/app.py': '/examples/research-agent/',
  'examples/end-to-end/research-agent/run_e2e.py': '/examples/research-agent/',
  'examples/end-to-end/devsecops-agent/emulators.py': '/examples/devsecops-agent/',
  'examples/end-to-end/devsecops-agent/app.py': '/examples/devsecops-agent/',
  'examples/end-to-end/devsecops-agent/run_e2e.py': '/examples/devsecops-agent/',
  'examples/end-to-end/postgres-workbench/README.md': '/examples/postgres-workbench/',
};

function rewriteLineLinks(line, srcDirRelative) {
  // Match standalone inline code spans left-to-right first so `[a](b)` stays verbatim,
  // while `[`code`](target)` links outside standalone backticks still rewrite cleanly.
  const tokenRegex =
    /(`+)([^\r\n]*?)\1|(!?)\[((?:[^[\]`]|`[^`]*`)+)\]\(([^)\s]+)(\s+"[^"]*")?\)/g;

  return line.replace(
    tokenRegex,
    (full, codeTicks, _codeBody, bang, label, target, titlePart = '') => {
      if (codeTicks !== undefined) {
        return full;
      }
      if (
        target.startsWith('http://') ||
        target.startsWith('https://') ||
        target.startsWith('mailto:') ||
        target.startsWith('tel:') ||
        target.startsWith('#') ||
        target.startsWith('/')
      ) {
        return full;
      }

      const hashIdx = target.indexOf('#');
      const relPath = hashIdx === -1 ? target : target.slice(0, hashIdx);
      const hash = hashIdx === -1 ? '' : target.slice(hashIdx + 1);
      const baseDir = srcDirRelative.replace(/\\/g, '/');
      const joined = path.posix.normalize(baseDir ? `${baseDir}/${relPath}` : relPath);
      if (joined === '..' || joined.startsWith('../')) {
        return full;
      }
      const hashSuffix = hash ? `#${hash}` : '';

      if (!bang && INTERNAL_MAP[joined]) {
        return `[${label}](${INTERNAL_MAP[joined]}${hashSuffix}${titlePart})`;
      }
      const kind = bang ? 'raw' : relPath.endsWith('/') ? 'tree' : 'blob';
      return `${bang}[${label}](${GITHUB_REPO}/${kind}/main/${joined}${hashSuffix}${titlePart})`;
    }
  );
}

function rewriteRepoLinks(markdown, srcDirRelative) {
  const lines = markdown.split('\n');
  const out = [];
  let inFence = false;
  let fenceMarker = '';

  for (const line of lines) {
    const fenceMatch = line.match(/^\s*(`{3,}|~{3,})/);
    if (fenceMatch) {
      const marker = fenceMatch[1];
      if (!inFence) {
        inFence = true;
        fenceMarker = marker[0].repeat(marker.length);
      } else if (line.trim().startsWith(fenceMarker[0].repeat(fenceMarker.length))) {
        inFence = false;
        fenceMarker = '';
      }
      out.push(line);
      continue;
    }
    out.push(inFence ? line : rewriteLineLinks(line, srcDirRelative));
  }
  return out.join('\n');
}

const SYNC_TARGETS = [
  {
    src: path.join(REPO_ROOT, 'docs', 'designs', 'kest-v2-architecture.md'),
    dest: path.join(WEBSITE_ROOT, 'src', 'content', 'docs', 'architecture', 'specification.md'),
    title: 'Normative Architecture Specification (v2.0)',
    description:
      'Complete architectural specification for Kest v2: pure-Rust kernel, PyO3 abi3 bindings, Cedar 4.15, Stage 1B invariants, signed manifests, and SQLite WAL Merkle DAGs.',
  },
  {
    src: path.join(REPO_ROOT, 'docs', 'designs', 'kest-v2-user-journeys.md'),
    dest: path.join(WEBSITE_ROOT, 'src', 'content', 'docs', 'architecture', 'user-journeys.md'),
    title: 'Enterprise User Journeys & BDD Scenarios',
    description:
      'End-to-end enterprise personas and 32 Outside-In BDD acceptance scenarios across Milestone 1 and Milestone 2.',
  },
  {
    src: path.join(REPO_ROOT, 'CHANGELOG.md'),
    dest: path.join(WEBSITE_ROOT, 'src', 'content', 'docs', 'architecture', 'changelog.md'),
    title: 'Changelog',
    description: 'Release history for Kest v2 synced from the repository root.',
  },
  {
    src: path.join(REPO_ROOT, 'examples', 'README.md'),
    dest: path.join(WEBSITE_ROOT, 'src', 'content', 'docs', 'examples', 'overview.md'),
    title: 'Examples Overview',
    description: 'Catalog of 11 focused concept snippets and 3 end-to-end Kest v2.2 applications.',
  },
];

for (const target of SYNC_TARGETS) {
  if (!fs.existsSync(target.src)) {
    throw new Error(`Missing source document: ${target.src}`);
  }
  const srcRel = path.relative(REPO_ROOT, target.src).replace(/\\/g, '/');
  const srcDirRel = path.posix.dirname(srcRel) === '.' ? '' : path.posix.dirname(srcRel);
  const raw = normalizeLf(fs.readFileSync(target.src, 'utf8'));
  const withoutFrontmatter = raw.replace(/^---\n[\s\S]*?\n---\n+/, '');
  const withoutLeadingH1 = withoutFrontmatter.replace(/^#\s+.+\n+/, '');
  const rewrittenBody = rewriteRepoLinks(withoutLeadingH1, srcDirRel);
  const frontmatter = [
    '---',
    `title: ${JSON.stringify(target.title)}`,
    `description: ${JSON.stringify(target.description)}`,
    '---',
    '',
    `> Synced automatically from repository source (\`${srcRel}\`).`,
    '',
    '',
  ].join('\n');

  fs.mkdirSync(path.dirname(target.dest), { recursive: true });
  fs.writeFileSync(target.dest, `${frontmatter}${rewrittenBody}`, 'utf8');
  console.log(`Synced ${srcRel} -> ${path.relative(REPO_ROOT, target.dest)}`);
}

const EXAMPLE_PAGES = [
  {
    slug: 'minimal-quickstart',
    tier: 'snippets',
    title: 'Minimal Quickstart',
    description:
      'Bootstrap an offline KestRuntime via the top-level kest package, wire a central dispatch_tool choke point, enforce TOOL_UNCLASSIFIED and CONFUSED_DEPUTY_BLOCK, and verify/explain the SQLite WAL ledger.',
    runCmd: 'proto run uv -- run python examples/snippets/minimal-quickstart/main.py',
    summary:
      'Realistic standalone quickstart using `from kest import KestRuntime`: shows a `TOOLS` registry + `dispatch_tool` choke point (`read_logs` allowed, undeclared `merge_pr` blocked with `TOOL_UNCLASSIFIED`, `read_external_pr` → `grant_iam_role` blocked with `CONFUSED_DEPUTY_BLOCK`), followed by offline `verify_ledger_files` and `explain_session`.',
    files: ['examples/snippets/minimal-quickstart/main.py'],
  },
  {
    slug: 'cedar-forbid-override',
    tier: 'snippets',
    title: 'Cedar Forbid Override',
    description:
      'Show how a 5-line explicit Cedar forbid rule overrides a broad permit rule once sensitive_data taint is active.',
    runCmd: 'proto run uv -- run python examples/snippets/cedar-forbid-override/main.py',
    summary:
      'Self-contained snippet demonstrating `org:forbid-web-search-after-sensitive` dominating `org:allow-safe-reads`: `web_search` passes on a clean session, reading a sensitive memo stamps `sensitive_data`, and the next `web_search` fails closed with `CEDAR_DEFAULT_DENY`.',
    files: ['examples/snippets/cedar-forbid-override/main.py'],
  },
  {
    slug: 'two-phase-zone-barrier',
    tier: 'snippets',
    title: 'Two-Phase Geo Zone Barrier',
    description:
      'Enforce US/EU/CN/ROW COI data-residency walls with pre-call request_arg_pointer checks, post-response JSON pointer scanning, and permanent SESSION_LOCKED.',
    runCmd: 'proto run uv -- run python examples/snippets/two-phase-zone-barrier/main.py',
    summary:
      'Self-contained snippet configuring `coi_groups.regions` and `zone_mode: "two_phase"` on `crm_search`: `acct_us_001` locks `regions=US`, `acct_eu_001` fails pre-call (`CHINESE_WALL_CONFLICT`), an unscoped reply leaking `EU` fails post-response (`POST_RESPONSE_ZONE_VIOLATION`), and clean `save_note` then hits `SESSION_LOCKED`.',
    files: ['examples/snippets/two-phase-zone-barrier/main.py'],
  },
  {
    slug: 'break-glass-approval',
    tier: 'snippets',
    title: 'Break-Glass v2.0 Approvals',
    description:
      'Exercise the full privileged-mutation approval lifecycle: CONFUSED_DEPUTY_BLOCK, legacy v1.0 rejection, single-use v2.0 allow, and APPROVAL_REPLAYED.',
    runCmd: 'proto run uv -- run python examples/snippets/break-glass-approval/main.py',
    summary:
      'Self-contained snippet demonstrating why only signed, session-bound `schema_version: "2.0"` receipts clear `CONFUSED_DEPUTY_BLOCK` — and how atomic `consumed_jtis` tracking blocks replays with `APPROVAL_REPLAYED`.',
    files: ['examples/snippets/break-glass-approval/main.py'],
  },
  {
    slug: 'quarantined-subagent-return',
    tier: 'snippets',
    title: 'Quarantined Subagent Return',
    description:
      'Contain prompt injection inside a zero-egress leaf subagent using strict enum-constrained quarantine_schemas JSON.',
    runCmd: 'proto run uv -- run python examples/snippets/quarantined-subagent-return/main.py',
    summary:
      'Self-contained snippet showing `UPWARD_TAINT_REJECTED` on an unvalidated return from a tainted leaf `researcher` subagent, followed by an accepted `research_summary_v1` JSON return that leaves the root orchestrator clean for `send_email`.',
    files: ['examples/snippets/quarantined-subagent-return/main.py'],
  },
  {
    slug: 'fastapi-service',
    tier: 'snippets',
    title: 'FastAPI Service & PoP Handoff',
    description:
      'Protect ASGI/FastAPI routes with KestMiddleware, verify Kest-Lineage and Kest-PoP headers, and return opaque HTTP 403 CAPABILITY_UNAVAILABLE JSON.',
    runCmd: 'proto run uv -- run python examples/snippets/fastapi-service/main.py',
    summary:
      'Demonstrates service-to-service delegation into a FastAPI app wrapped with `KestMiddleware`, request binding via `get_current_session()`, and automatic HTTP 403 denial translation.',
    files: ['examples/snippets/fastapi-service/main.py'],
  },
  {
    slug: 'langgraph-fanout',
    tier: 'snippets',
    title: 'LangGraph Parallel Fan-Out',
    description:
      'Compile a real LangGraph StateGraph with Send() parallel fan-out, isolate per-branch denials in KestToolNode, and lock conflicting Chinese Wall branches via Lineage.merge.',
    runCmd: 'proto run uv -- run python examples/snippets/langgraph-fanout/main.py',
    summary:
      'Builds a real compiled LangGraph `StateGraph` using `Send()` parallel fan-out, `KestToolNode` (`copy_context()` permit isolation and `return_exceptions=True`), and `Annotated[LineageState, Lineage.merge]` to union taints while fail-closed locking conflicting COI branches.',
    files: ['examples/snippets/langgraph-fanout/main.py'],
  },
  {
    slug: 'mcp-server',
    tier: 'snippets',
    title: 'MCP v2 Server & Client Proofs',
    description:
      'Wrap an MCPServer with wrap_fastmcp_server, bind active sessions, generate KestMcpClient PoP headers, and block header-body smuggling.',
    runCmd: 'proto run uv -- run python examples/snippets/mcp-server/main.py',
    summary:
      'Shows fail-closed rejection on unbound MCP calls, bound `MCPServer.call_tool` execution, Streamable HTTP header signing via `KestMcpClient`, and `MCP_HEADER_BODY_MISMATCH` enforcement.',
    files: ['examples/snippets/mcp-server/main.py'],
  },
  {
    slug: 'shadow-to-enforce-rollout',
    tier: 'snippets',
    title: 'Shadow Mode, Epoch Rollout & Revocation',
    description:
      'Audit conflicts with ShadowAllow, fail closed on SHADOW_WINDOW_EXPIRED, upgrade live via reload_bundle, reject rollbacks, enforce CHINESE_WALL_CONFLICT, and revoke compromised keys.',
    runCmd: 'proto run uv -- run python examples/snippets/shadow-to-enforce-rollout/main.py',
    summary:
      'Exercises the full bundle lifecycle on `BundleRing`: time-bounded `shadow` mode, fail-closed expiry (`SHADOW_WINDOW_EXPIRED`), zero-downtime `reload_bundle`, rollback rejection, enforced `CHINESE_WALL_CONFLICT` post-upgrade, `revocation_epoch` grace-slot clearing, and offline `verify_ledger_files` / `explain_session`.',
    files: ['examples/snippets/shadow-to-enforce-rollout/main.py'],
  },
  {
    slug: 'ci-audit-and-policy-check',
    tier: 'snippets',
    title: 'CI Policy Check, Audits & Skills',
    description:
      'Run every kest CLI CI gate offline: dev-keygen, manifest verify, policy check regression/widening detection, static bypass scanning, runtime tripwire testing, and bundled skills install.',
    runCmd: 'proto run uv -- run python examples/snippets/ci-audit-and-policy-check/main.py',
    summary:
      'Invokes the real `kest` CLI across clean and failing CI cases: `kest dev-keygen`, `kest manifest verify`, `kest policy check` (detecting `widened_cedar_rules` and fixture regressions), `kest audit static` (catching raw `requests` + swallowed exceptions), `kest audit runtime` (trapping unpermitted subprocess egress), and `kest skills install`.',
    files: ['examples/snippets/ci-audit-and-policy-check/main.py'],
  },
  {
    slug: 'sqlite-ledger-lifecycle',
    tier: 'snippets',
    title: 'SQLite Ledger Lifecycle & SIEM',
    description:
      'Exercise Whole-DB Generation Rotation, atomic archival and local unlink, expired-session sealing (SESSION_LOCKED), online backup_live_state(), 14-key health_status(), offline OtlpHttpJsonLogSink SIEM tailing, and multi-segment verify_ledger_files / explain_session.',
    runCmd: 'proto run uv -- run python examples/snippets/sqlite-ledger-lifecycle/main.py',
    summary:
      'Self-contained offline demonstration of the SQLite ledger lifecycle: `RotationConfig` generation rotation across an active session, `LocalDirectoryArchiveSink` verified archival + unlink, expired-session sealing (`SESSION_LOCKED`), `backup_live_state()` with `.current.json` SHA-256 verification, 14-key `health_status()` probe, `OtlpHttpJsonLogSink` over `httpx.MockTransport` (zero raw payload leakage), deleted-prefix tamper detection, `--allow-archived-prefix`, and cross-generation `explain_session`.',
    files: ['examples/snippets/sqlite-ledger-lifecycle/main.py'],
  },
  {
    slug: 'research-agent',
    tier: 'end-to-end',
    title: 'Enterprise Research Agent (E2E)',
    description:
      'Real deepagents create_deep_agent supervisor and quarantined CompiledSubAgent M&A research agent enforcing Chinese Walls, two-phase CRM response scanning, Lethal Trifecta blocking, and KestMiddleware handoffs.',
    runCmd: 'proto run uv -- run python examples/end-to-end/research-agent/run_e2e.py',
    summary:
      'Runs `research-lead` (`deepagents.create_deep_agent`) and quarantined `filing-reader` (`CompiledSubAgent`) across all 5 M&A scenarios (`UJ-RES-09`) with MarketFeed/Email/Vault/CRM/HTTP emulators, MCP v2, and `KestMiddleware` `research-writer` audit.',
    files: [
      'examples/end-to-end/research-agent/emulators.py',
      'examples/end-to-end/research-agent/app.py',
      'examples/end-to-end/research-agent/run_e2e.py',
    ],
  },
  {
    slug: 'devsecops-agent',
    tier: 'end-to-end',
    title: 'Enterprise DevSecOps Agent (E2E)',
    description:
      'Real LangGraph StateGraph + MCPServer DevSecOps triage agent with PagerDuty, GitHub, CloudInfra, out-of-band Approval Portal, and IMDS emulators handing off to KestMiddleware.',
    runCmd: 'proto run uv -- run python examples/end-to-end/devsecops-agent/run_e2e.py',
    summary:
      'Runs `secops-triage` as a compiled LangGraph `StateGraph` agent (`BaseChatModel` + `Lineage.merge`) wired to a real `wrap_fastmcp_server`-protected `MCPServer`, while emulating external dependencies across all 5 incident-response scenarios (`UJ-OPS-08`) and delegating into `secops-deployer` behind `KestMiddleware`.',
    files: [
      'examples/end-to-end/devsecops-agent/emulators.py',
      'examples/end-to-end/devsecops-agent/app.py',
      'examples/end-to-end/devsecops-agent/run_e2e.py',
    ],
  },
  {
    slug: 'postgres-workbench',
    tier: 'end-to-end',
    title: 'PostgreSQL 17 Workbench & Golden E2E',
    description:
      'Minimal 5-tool single-session golden E2E covering all 10 enforced denial codes over Docker PostgreSQL 17, pinned open-websearch MCP, Astro side-by-side chatbot workbench, and reproducible 2-part video pipeline.',
    runCmd: 'proto run moon -- run postgres-workbench:serve',
    summary:
      'Flagship interactive workbench exercising `PostgresCoalescedStore`, `deepagents.create_deep_agent`, live DuckDuckGo MCP (`open-websearch@2.2.0`), selectable `openrouter/free` vs `kest-mock-v1` adapters, and reproducible `1280×720` video builders (`video/`).',
    files: [
      'examples/end-to-end/postgres-workbench/policy/manifest.json',
      'examples/end-to-end/postgres-workbench/policy/policy.cedar',
    ],
  },
];

for (const ex of EXAMPLE_PAGES) {
  const sections = [
    '---',
    `title: ${JSON.stringify(ex.title)}`,
    `description: ${JSON.stringify(ex.description)}`,
    '---',
    '',
    `> Live source synced automatically from \`examples/${ex.tier}/${ex.slug}/\`. Tested in CI on every commit and release.`,
    '',
    ex.summary,
    '',
    '## Run Locally',
    '',
    '```bash',
    ex.runCmd,
    '```',
    '',
  ];

  for (const relFile of ex.files) {
    const absFile = path.join(REPO_ROOT, relFile);
    if (!fs.existsSync(absFile)) {
      throw new Error(`Missing example source file: ${absFile}`);
    }
    const code = normalizeLf(fs.readFileSync(absFile, 'utf8')).trimEnd();
    const fence = chooseFence(code);
    const lang = relFile.endsWith('.json') ? 'json' : relFile.endsWith('.cedar') ? 'txt' : 'python';
    sections.push(`## Source: \`${relFile}\``, '', `${fence}${lang}`, code, fence, '');
  }

  const dest = path.join(WEBSITE_ROOT, 'src', 'content', 'docs', 'examples', `${ex.slug}.md`);
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(dest, `${sections.join('\n')}`, 'utf8');
  console.log(`Synced example page -> ${path.relative(REPO_ROOT, dest)}`);
}

// Copy canonical JSON Schemas to public/schemas/ so kest.sh hosts them directly for IDE $schema hints
const SCHEMA_FILES = ['manifest.v2.schema.json'];
for (const schemaName of SCHEMA_FILES) {
  const srcSchema = path.join(REPO_ROOT, 'schemas', schemaName);
  if (!fs.existsSync(srcSchema)) {
    throw new Error(`Missing schema file: ${srcSchema}`);
  }
  const destSchema = path.join(WEBSITE_ROOT, 'public', 'schemas', schemaName);
  fs.mkdirSync(path.dirname(destSchema), { recursive: true });
  fs.copyFileSync(srcSchema, destSchema);
  console.log(`Synced schema -> ${path.relative(REPO_ROOT, destSchema)}`);
}

function cleanMarkdownInline(text) {
  return text
    .replace(/\[([^\]]+)\]\([^)]+\)/g, '$1')
    .replace(/`([^`]+)`/g, '$1')
    .replace(/\*\*([^*]+)\*\*/g, '$1')
    .replace(/\*([^*]+)\*/g, '$1')
    .replace(/\s+/g, ' ')
    .trim();
}

function truncateAtWord(text, maxLen = 130) {
  if (text.length <= maxLen) return text;
  const slice = text.slice(0, maxLen - 1);
  const lastSpace = slice.lastIndexOf(' ');
  const trimmed = (lastSpace > maxLen * 0.6 ? slice.slice(0, lastSpace) : slice).replace(
    /[\s.,;:—-]+$/,
    ''
  );
  return `${trimmed}…`;
}

function parseBulletHighlight(section, bulletText, firstSubBullet = '') {
  const boldMatch = bulletText.match(/^\*\*([^*]+)\*\*\s*(?::|—|--|-)?\s*(.*)$/);
  if (boldMatch) {
    const title = cleanMarkdownInline(boldMatch[1]).replace(/[:\s]+$/, '');
    const rawBody = boldMatch[2].trim() || firstSubBullet;
    const summary = rawBody ? truncateAtWord(cleanMarkdownInline(rawBody), 130) : '';
    return { section, title, summary };
  }
  return {
    section,
    title: '',
    summary: truncateAtWord(cleanMarkdownInline(bulletText), 130),
  };
}

function syncReleaseHighlights() {
  const pkgPath = path.join(WEBSITE_ROOT, 'package.json');
  const changelogPath = path.join(REPO_ROOT, 'CHANGELOG.md');
  if (!fs.existsSync(changelogPath)) {
    throw new Error(`Missing CHANGELOG.md: ${changelogPath}`);
  }
  const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
  const raw = normalizeLf(fs.readFileSync(changelogPath, 'utf8'));
  const lines = raw.split('\n');

  const releaseHeadingRe = /^## \[(\d+\.\d+\.\d+(?:[.-][0-9A-Za-z.-]+)?)\]\s*-\s*(\d{4}-\d{2}-\d{2})\s*$/;
  const unreleasedHeadingRe = /^## \[Unreleased\]/i;
  const sectionHeadingRe = /^###\s+(.+?)\s*$/;

  const releases = [];
  let current = null;
  let currentSection = '';
  let lastTopBullet = null;

  for (const line of lines) {
    const relMatch = line.match(releaseHeadingRe);
    if (relMatch) {
      if (current) releases.push(current);
      const version = relMatch[1];
      const date = relMatch[2];
      const slug = `${version.toLowerCase().replace(/[^a-z0-9-]/g, '')}---${date}`;
      current = {
        version,
        date,
        slug,
        changelogHref: `/architecture/changelog/#${slug}`,
        releaseUrl: `https://github.com/eterna2/kest/releases/tag/v${version}`,
        sections: [],
        highlights: [],
        _rawBullets: [],
      };
      currentSection = '';
      lastTopBullet = null;
      continue;
    }
    if (unreleasedHeadingRe.test(line)) {
      if (current) releases.push(current);
      current = null;
      currentSection = '';
      lastTopBullet = null;
      continue;
    }
    if (!current) continue;

    const secMatch = line.match(sectionHeadingRe);
    if (secMatch) {
      currentSection = secMatch[1].trim();
      if (!current.sections.includes(currentSection)) {
        current.sections.push(currentSection);
      }
      lastTopBullet = null;
      continue;
    }

    if (line.startsWith('- ')) {
      const bullet = {
        section: currentSection || 'Changes',
        text: line.slice(2).trim(),
        firstSub: '',
      };
      current._rawBullets.push(bullet);
      lastTopBullet = bullet;
    } else if (/^\s{2,}-\s+/.test(line) && lastTopBullet && !lastTopBullet.firstSub) {
      lastTopBullet.firstSub = line.replace(/^\s+-\s+/, '').trim();
    }
  }
  if (current) releases.push(current);

  if (!releases.some((r) => r.version === pkg.version)) {
    throw new Error(
      `CHANGELOG.md is missing a "## [${pkg.version}] - YYYY-MM-DD" entry matching website/package.json (${pkg.version}).`
    );
  }

  const formattedReleases = releases.slice(0, 3).map((r) => ({
    version: r.version,
    date: r.date,
    slug: r.slug,
    changelogHref: r.changelogHref,
    releaseUrl: r.releaseUrl,
    sections: r.sections,
    highlights: r._rawBullets
      .slice(0, 4)
      .map((b) => parseBulletHighlight(b.section, b.text, b.firstSub)),
  }));

  const dest = path.join(WEBSITE_ROOT, 'src', 'data', 'releases.json');
  fs.mkdirSync(path.dirname(dest), { recursive: true });
  fs.writeFileSync(
    dest,
    `${JSON.stringify({ latestVersion: pkg.version, releases: formattedReleases }, null, 2)}\n`,
    'utf8'
  );
  console.log(`Synced release highlights -> ${path.relative(REPO_ROOT, dest)}`);
}

syncReleaseHighlights();
