# Google Antigravity & Multi-Harness Autonomous Coding Setup Guide (2026)

> **Verified Against:** Official Google Antigravity documentation (`antigravity.google/llms.txt`, `rules.md`, `skills.md`, `hooks.md`, `plugins.md`, `mcp.md`, `permissions.md`, `sandbox.md`, `subagents.md`, `settings.md`, `customization-discovery.md`, `commands/goal.md`, `swarm.md`, `cli/best-practices.md`, `learn/verification-and-guardrails.md`), local `agy-customizations` docs, `proto 0.62.2` (`proto mcp --info`), `moon` v2 (`.moon/toolchains.yml`), and Elephant-Goldfish Model (`egm v0.2.0`).  
> **Target Workspace Context:** `kest-redesign` (polyglot `moon` v2 + `proto` monorepo with immutable `archived/` and `spec/SPEC-v0.3.0.md`, plus bundled `.agents/plugins/egm`).

---

## 1. Recommended Antigravity Workspace Layout & Context Budget Rules

### 1.1 Canonical Workspace Directory Tree

Antigravity discovers customizations from two scopes: **Workspace** (`.agents/` plus `AGENTS.md` / `GEMINI.md`, committed to VCS) and **Personal** (`~/.gemini/config/`, `~/.gemini/AGENTS.md`, `~/.gemini/GEMINI.md`, `~/.agents/skills/`). Note that while Antigravity recognizes legacy `.agent/`, `_agents/`, and `_agent/` directories, **`.agents/` is the canonical path for new projects**.

```text
<repo-root>/
├── AGENTS.md                         # Canonical cross-harness invariants (always_on, < 24 KB)
├── GEMINI.md                         # Optional Antigravity-specific invariants or @[label](path) includes
├── .prototools                       # Authoritative runtime/toolchain pins (proto)
├── moon.yml                          # Root polyglot verification & config-lint tasks
├── .moon/
│   ├── workspace.yml                 # Monorepo project globs & VCS sync
│   └── toolchains.yml                # Moon v2 toolchain config (WASM plugins / versionFromPrototools)
├── .agents/
│   ├── hooks.json                    # Deterministic lifecycle guards (PreToolUse, PostToolUse, Stop, etc.)
│   ├── mcp_config.json               # Workspace-scoped MCP servers (requires Workspace Trust)
│   ├── rules.json                    # Optional manifest to load nested rules beyond 1-level scan
│   ├── skills.json                   # Optional manifest to load nested/shared skills
│   ├── agents.json                   # Optional manifest for nested custom subagents
│   ├── plugins.json                  # Optional manifest for shared plugin paths
│   ├── rules/                        # Modular rules (YAML frontmatter `trigger:` REQUIRED)
│   │   ├── architecture.md           # trigger: model_decision
│   │   ├── security-invariants.md    # trigger: always_on (keep terse)
│   │   ├── python-sdk.md             # trigger: glob ("**/*.py")
│   │   └── rust-kernel.md            # trigger: glob ("**/*.rs, Cargo.toml")
│   ├── skills/                       # Progressive-disclosure runbooks (scanned 1 level deep)
│   │   ├── tdd-verification-gate/
│   │   │   ├── SKILL.md
│   │   │   └── scripts/verify.mjs
│   │   ├── moon-polyglot-runner/
│   │   │   └── SKILL.md
│   │   └── security-secret-audit/
│   │       ├── SKILL.md
│   │       └── references/checklist.md
│   ├── agents/                       # Custom subagent personas (scanned 1 level deep)
│   │   ├── critic-auditor.md         # Read-only, model: pro
│   │   └── test-verifier.md          # Sandboxed verification runner
│   ├── plugins/                      # Workspace-local plugins (must place hooks.json at plugin root)
│   │   └── egm/                      # Elephant-Goldfish Model v0.2.0
│   └── scripts/                      # Cross-platform hook & verification scripts (Node/Python)
│       ├── pre-tool-guard.mjs
│       ├── post-tool-redact.mjs
│       └── stop-verify-gate.mjs
├── .gemini/
│   └── config.json                   # Optional: {"personal_customization_dir": "people/{user}"}
└── docs/
    ├── designs/                      # Approved EGM specifications (post-review)
    └── research/                     # Architecture & tooling research
```

### 1.2 Discovery Mechanics & Precedence

1. **Upward Directory Walk (No Downward Scan):** Antigravity walks upward from the current working directory (`cwd` / workspace folder) to the repository root (`.git` or non-colocated Jujutsu `.jj`), loading `AGENTS.md`, `GEMINI.md`, and `.agents/` at each ancestor level. It **never** descends into subfolders below `cwd` (e.g., opening the repo root will *not* load `services/api/AGENTS.md` automatically).
2. **One-Level Scan Depth:** `.agents/rules/`, `.agents/skills/`, and `.agents/agents/` are scanned **one level deep** (except versioned skill layouts `skills/<package>/<version>/SKILL.md`, which resolve `stable` or highest SemVer). Anything nested deeper (e.g. `.agents/rules/security/keys.md`) is silently skipped unless registered via `include_only` in `.agents/rules.json`, `skills.json`, or `agents.json`.
3. **Name-Collision Precedence (Highest to Lowest):**
   1. Per-user repo folder (`personal_customization_dir` in `.gemini/config.json`)
   2. Workspace `.agents/` (including manifests)
   3. Global `~/.gemini/config/` (CLI also checks `~/.gemini/antigravity-cli/skills/` and `~/.gemini/skills/` above workspace/global)
   4. Global cross-tool `~/.agents/skills/`
   5. Built-in skills/agents
   *(Rules are cumulative and deduplicated by resolved file path rather than overriding each other; plugin skills are namespaced `<plugin>:<skill>`.)*
4. **Workspace Trust Gate:** In the Antigravity App, **executable** workspace customizations—`.agents/hooks.json`, `.agents/mcp_config.json`, workspace custom agents, Python workflows, and executable plugin components—remain blocked in **Restricted Mode** until you trust every folder in the project. Pure Markdown rules and skills load without trust.

### 1.3 Context Budget Rules & Progressive Disclosure

Antigravity enforces hard byte, line, and token ceilings to prevent prompt bloat and silent truncation:

| Surface / Artifact | Hard Limit / Budget | Runtime Behavior When Exceeded | Design Practice |
| :--- | :--- | :--- | :--- |
| **Single Rule File** (`AGENTS.md`, `GEMINI.md`, `.agents/rules/*.md`) | **24 KB (`24,000` bytes)** after `@[label](path)` expansion | Truncated on line boundaries past 24,000 bytes. | Keep `AGENTS.md` under ~6–10 KB; split domain specifics into `model_decision` or `glob` rules. |
| **Aggregate Rules Budget** (`defaultRulesBudget`) | **20,000 tokens** shared across all active global + `always_on` rules | Over-budget rules are demoted from inline text to lightweight pointers (`- <path>: <description>`). Built-in plugin rules are exempt. | Add `description:` frontmatter to `AGENTS.md`/`GEMINI.md` and `always_on` rules so demoted rules still expose an accurate fallback summary. |
| **Aggregate Customization Budget** | **20,000 tokens** shared across active user **skills** (`name`, path, `description`), **custom subagents**, **workflows**, and **MCP tools** | Largest items are evicted first: evicted skills degrade to name-only entries without descriptions. Built-in skills are exempt. | Keep skill `description` concise (<= 1,024 chars), avoid unneeded eager MCP tools (`"eager": true`), and split monolithic skills. |
| **Preloaded `SKILL.md` Body** | **24 KB (`24,000` bytes)** after YAML frontmatter | Truncated from the bottom at 24,000 bytes; `agy plugin validate` warns above 24 KB. | Keep `SKILL.md` body under **500 lines** (Agent Skills open standard) and under ~12–16 KB. |
| **On-Demand File Read Ceiling** | **800 lines** or **45 KiB (`46,080` bytes)** per read | Requires multi-pass reads (`StartLine`/`EndLine` or `ByteOffset`), risking missed instructions. | Offload schemas, checklists, and long examples to `references/*.md` (1 level deep) and link with explicit read conditions. |

#### Rule Frontmatter Pitfalls to Avoid
- Every `.md` file inside `.agents/rules/` **must** start with YAML frontmatter declaring `trigger:` in `snake_case`: `always_on`, `model_decision`, `glob`, or `manual`.
- **Silent discard:** Omitting frontmatter or using camelCase (`alwaysOn`, `modelDecision`) causes Antigravity to silently discard the rule.
- **YAML glob quoting:** Always quote `globs: "*.py, *_test.py"` so YAML does not parse leading `*` as an alias anchor.
- **Two `@` syntaxes inside rules:**
  - `@[label](relative/path.md)` **inlines** the target file (stripping YAML frontmatter) *before* the 24 KB check.
  - `@path/to/file.ts` **does not inline**; it rewrites to a canonical workspace path (`@/workspace/path`) for on-demand reads.

---

## 2. Recommended Core Autonomous Coding Skills & Workflows

### 2.1 Spec-Driven Loop: Elephant-Goldfish Model (`egm v0.2.0`)

Installed in this workspace at `.agents/plugins/egm/` (or globally via `agy plugin install https://github.com/google/elephant-goldfish-model`), **EGM v0.2.0** prevents "shared blind spots" in long context windows by separating **Elephant** (full project + conversation context) from **Goldfish** (fresh, zero-history subagents reading only the document and referenced code):

1. **`/egm:egm-brainstorm <idea>`**: Clarifies requirements with the user, runs multi-lens Goldfish critiques against the proposal, and writes `concepts_brief.md`.
2. **`/egm:egm-draft`**: Iteratively converts `concepts_brief.md` (or notes) into `design_draft.md` section-by-section, pausing for human trade-off decisions.
3. **`/egm:egm-review <path/to/design.md>`**: Executes a five-stage fresh-context Goldfish audit (`zoom_out`, `comprehension`, `design_critic`, intermediate zoom-out, `implementation_readiness`) and produces `consolidated_review_report.md` / `goldfish_review_report.md`.
   - **Hard isolation guardrail:** If the host runtime cannot spawn genuinely fresh-context subagents (e.g., standalone Antigravity IDE), EGM **halts** rather than faking a review in the contaminated parent turn. *(Note: Antigravity CLI, Antigravity App, and IDE extensions support `invoke_subagent`; standalone Antigravity IDE does not.)*
4. **`/egm:egm-resolve`**: Works through open review findings until `Status: resolved`, after which the spec is promoted to `docs/designs/<feature>.md` for human approval before implementation.
5. **Companion EGM v0.2.0 skills:**
   - `/egm:egm-lite`: Fast-track checklist/execution/review loop for small refactors, spec revisions, and bug fixes.
   - `/egm:egm-bootstrap <path>`: Bottom-up recursive `README.md` generation to build architectural context maps.
   - `/egm:egm-drift-report docs/designs/`: Weekly audit comparing checked-in specs against live code to catch spec/code divergence.
6. **Artifact directory configuration:** Add `EGM artifact directory: .dev/docs` to `AGENTS.md` (and `.gitignore` `.dev/docs/`) if you want scratch briefs/drafts isolated from `docs/designs/` during drafting.
7. **Known host-instruction caveat:** EGM issue `#237` notes that while Antigravity CLI and Codex CLI isolate *parent conversation turns*, they still inject repository `AGENTS.md` / `GEMINI.md` into subagents. Put stable workspace invariants in `AGENTS.md`, and place assumptions that Goldfish *must* challenge inside the design document's explicit review criteria rather than in `AGENTS.md`.

### 2.2 TDD Verification Gate Skill (`tdd-verification-gate`)

Antigravity's `/goal` and CLI best practices emphasize that verification must be embedded in the loop, never bolted on after the diff:

- **Protocol:**
  1. **Red:** Before modifying implementation code, author or update a failing unit/integration test reproducing the bug or requirement (`moon run <proj>:test` / `pytest` / `cargo test` / `bun test`). Record the failing output.
  2. **Green:** Implement the minimal change to satisfy the failing test.
  3. **Refactor & Full Matrix:** Run type-checks, linters, and full package tests (`moon ci` or `moon run :check :test`), plus `/browser` live DOM/console/screenshot checks for UI changes.
  4. **Anti-Weakening Invariant:** Never delete, skip, or relax existing assertions to make a failing suite pass; inspect test diffs first in `/diff` or via a separate verifier subagent.
- **Negative trigger in `SKILL.md`:** Include `"Don't use for pure documentation edits or read-only architecture research"` so it doesn't over-trigger.

### 2.3 Actor-Critic Model-Tiered Review

Separating generation (**Actor**) from verification (**Critic**) catches hallucinated APIs, weakened assertions, and security regressions:

1. **Swarm Cross-Model Verification (`/swarm`):**
   ```text
   /swarm Implement feature X across packages/core and packages/gateway. Assign one worker per package, and run @verifier on a different model to review all diffs for weakened assertions, race conditions, and run moon run :test.
   ```
   - Coordinator assigns non-overlapping file ownership, spawns `@verifier` (plus `@monitor` to wake stalled threads), and communicates via the shared board (`@name`, `@all`). Idle workers sleep at zero token cost.
   - Use **git worktree isolation** when parallel workers might touch shared build outputs.
2. **Custom Critic Subagent (`.agents/agents/critic-auditor.md`):**
   ```markdown
   ---
   name: critic-auditor
   description: Independent read-only code and security critic. Use after implementation edits to audit diffs, test integrity, and architectural invariants before completion.
   tools:
     - read_file
     - run_command
     - send_message
   excludeDefaultComponents: true
   subagent: true
   mainAgent: false
   model: pro
   commandExecutionPolicy: sandbox
   ---
   # Critic Auditor
   Audit the proposed diff against the approved specification and repository invariants.
   1. Verify no existing test assertions were weakened or deleted.
   2. Verify fail-closed error handling and absence of hardcoded secrets or globals.
   3. Run read-only checks/tests in sandbox and report PASS or BLOCKING findings with exact file:line citations.
   ```
   > **Important:** Antigravity's docs warn that a misspelled tool name in `tools:` can cause a custom subagent to hang. Always use exact built-in names (`read_file`, `edit_file`, `write_file`, `run_command`, `send_message`, `search_web`, `manage_task`). When `excludeDefaultComponents: true` is set, explicitly include `send_message` so the subagent can reply.
3. **Orchestrator Model Tiering (`settings.json`):** Configure `orchestrator.planner` (reasoning-heavy `pro` tier) and `orchestrator.executor` (fast `flash` / execution tier) in `~/.gemini/antigravity-cli/settings.json`. For single hard algorithmic/concurrency bugs, use `/boost`; for multi-milestone migrations with `Critic`/`Challenger`/`Auditor`/`Success Auditor` gates, use `/teamwork`.

### 2.4 `proto` & `moon` v2 Polyglot Task Runner Skill

In polyglot workspaces (`moon = "2.6.10"`, `uv = "0.13.16"`, `bun = "1.4.5"`, `node = "26.15.0"`, `python = "3.15.3"`, `rust = "1.100.1"`):

- **Single Version Truth (`.prototools`):** All runtimes are pinned in `.prototools`. In `.moon/toolchains.yml`, idiomatic `moon` v2 setups use `versionFromPrototools: true` (or matching pinned versions) and WASM toolchain plugins rather than relying on host-installed global binaries.
- **Skill Behavior (`moon-polyglot-runner`):**
  - Always execute tools via `proto run <tool> -- ...` or `moon run <project>:<task>` (never bare global `python`, `node`, `pytest`, or `cargo`, which may drift from `.prototools`).
  - Discover project graph and targets with `proto run moon -- query projects` and `proto run moon -- query tasks` before inventing ad-hoc commands.
  - Run affected-only CI verification locally with `proto run moon -- ci` or targeted `proto run moon -- run kest-monorepo:lint-configs`.

### 2.5 Security & Secret Audit Skill (`security-secret-audit`)

- Pair a `SKILL.md` checklist (referencing `references/owasp-agentic-checklist.md`) with deterministic `PreToolUse` / `PostToolUse` hooks (Section 3) and a read-only `critic-auditor` subagent.
- Checks for: credential/key literals, unsafe `eval`/shell interpolation, fail-open `except Exception` blocks, missing audience/signature validation, and accidental exposure of `.env`, `~/.ssh`, or cloud credentials.

---

## 3. Exact, Valid `hooks.json` Patterns (CamelCase ProtoJSON Schema)

### 3.1 Critical Schema & Execution Rules

1. **Strict ProtoJSON (camelCase):** All payload keys on `stdin` and `stdout` use **camelCase** (`conversationId`, `hookEventName`, `toolCall`, `stepIdx`, `invocationNum`, `initialNumSteps`, `executionNum`, `terminationReason`, `fullyIdle`, `continuationActive`, `overwriteResult`, `injectSteps`, `terminationBehavior`). Unknown top-level keys on `stdout` cause strict protojson deserialization failure (`PreInvocationHookResult`, etc.).
2. **Event Structure Difference:**
   - **`PreToolUse` & `PostToolUse`:** **Grouped** array of `{ "matcher": "<regex>", "hooks": [ { "type": "command", "command": "...", "timeout": 10 } ] }`. Matchers compare **verbatim** against active tool names (`read_file`, `write_file`, `edit_file`, `run_command`, `call_mcp_tool`, `mcp_.*`, `browser_.*`)—retired names like `view_file` or `write_to_file` do not match.
   - **`SessionStart`, `PreInvocation`, `PostInvocation`, `Stop`:** **Flat** array of handler objects directly under the event key (`matcher` is ignored).
3. **Fail-Open Trap on User/Workspace Hooks:** User and workspace `.agents/hooks.json` hooks **fail open** on non-zero exit codes, timeouts, missing binaries, or invalid JSON. **To block a tool call in `PreToolUse`, your script MUST exit `0` and print `{"decision": "deny", "reason": "..."}` to `stdout`.** Wrap scripts in `try/catch` so unexpected script errors also exit `0` with `"decision": "deny"` on safety gates. (Organization-required enterprise `PreToolUse` hooks remain fail-closed.)
4. **Cross-Platform Invocation (Windows + macOS/Linux):** Antigravity runs hook `command`s via `sh -c` on Unix and `cmd.exe` on Windows from the directory containing `hooks.json` (`.agents/`). `./scripts/guard.sh` fails on Windows. Invoke **`node ./.agents/scripts/...`** or **`proto run python -- ./.agents/scripts/...`** (if `hooks.json` is in `.agents/`, relative paths start from `.agents/`, so `./scripts/...`).

### 3.2 Production `.agents/hooks.json`

Save to `.agents/hooks.json` (relative `command` paths resolve from `.agents/`):

```json
{
  "protect-archived-and-immutable": {
    "PreToolUse": [
      {
        "matcher": "write_file|edit_file|run_command",
        "hooks": [
          {
            "type": "command",
            "command": "node ./scripts/guard-immutable.mjs",
            "timeout": 5
          }
        ]
      }
    ]
  },
  "secret-access-and-leak-guard": {
    "PreToolUse": [
      {
        "matcher": "read_file|write_file|edit_file|run_command",
        "hooks": [
          {
            "type": "command",
            "command": "node ./scripts/guard-secrets.mjs",
            "timeout": 5
          }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "read_file|run_command|call_mcp_tool|mcp_.*",
        "hooks": [
          {
            "type": "command",
            "command": "node ./scripts/redact-secrets.mjs",
            "timeout": 5
          }
        ]
      }
    ]
  },
  "session-context-bootstrap": {
    "SessionStart": [
      {
        "type": "command",
        "command": "node ./scripts/session-start.mjs",
        "timeout": 5
      }
    ]
  },
  "turn-start-invariant-reminder": {
    "PreInvocation": [
      {
        "type": "command",
        "command": "node ./scripts/pre-invocation-debounce.mjs",
        "timeout": 5
      }
    ]
  },
  "post-invocation-policy-check": {
    "enabled": false,
    "PostInvocation": [
      {
        "type": "command",
        "command": "node ./scripts/post-invocation.mjs",
        "timeout": 5
      }
    ]
  },
  "stop-verification-gate": {
    "Stop": [
      {
        "type": "command",
        "command": "node ./scripts/stop-verify-gate.mjs",
        "timeout": 25
      }
    ]
  }
}
```

### 3.3 Concrete Hook Script Implementations

#### A. `PreToolUse` — Protecting `archived/` & Immutable Specs (`.agents/scripts/guard-immutable.mjs`)

Normalizes Windows backslashes/drive letters and blocks `write_file`, `edit_file`, or shell writes targeting `archived/` or `spec/SPEC-v0.3.0.md`. Fails closed (exits `0` with `decision: "deny"`) on parse/internal error.

```javascript
import fs from "node:fs";

const deny = (reason) => {
  process.stdout.write(JSON.stringify({ decision: "deny", reason }));
  process.exit(0);
};

try {
  const raw = fs.readFileSync(0, "utf8");
  const payload = JSON.parse(raw);
  const name = payload?.toolCall?.name ?? "";
  const args = payload?.toolCall?.args ?? {};
  const normalize = (p) => String(p ?? "").replace(/\\/g, "/").toLowerCase();

  const protectedPatterns = [
    /(^|\/)archived(\/|$)/,
    /(^|\/)spec\/spec-v0\.3\.0\.md$/,
    /(^|\/)\.git(\/|$)/
  ];

  if (name === "write_file" || name === "edit_file") {
    const target = normalize(args.Path);
    if (protectedPatterns.some((re) => re.test(target))) {
      deny(`Blocked ${name} on protected immutable path: ${args.Path}`);
    }
  }

  if (name === "run_command") {
    const cmd = normalize(args.CommandLine);
    const touchesProtected = protectedPatterns.some((re) => re.test(cmd));
    const mutatingVerb = /\b(rm|mv|cp|del|remove-item|move-item|set-content|out-file|tee|sed\s+-i|perl\s+-i|git\s+clean|chmod|chown)\b|>>?|2>/;
    if (touchesProtected && mutatingVerb.test(cmd)) {
      deny(`Blocked potentially mutating command targeting protected path: ${args.CommandLine}`);
    }
  }

  process.stdout.write(JSON.stringify({ decision: "allow" }));
} catch (err) {
  deny(`guard-immutable internal error (fail-closed): ${err?.message ?? String(err)}`);
}
```

#### B. `PreToolUse` & `PostToolUse` — Secret Access Blocking & Output Redaction

- **`guard-secrets.mjs` (`PreToolUse`)**: Blocks reading/writing `.env*`, `~/.ssh`, `~/.aws`, `*.pem`, `*.key`, or commands dumping secret files/env (`printenv`, `Get-ChildItem Env:`, `cat .env`), and blocks writing known high-confidence secret prefixes (`ghp_`, `github_pat_`, `AKIA[0-9A-Z]{16}`, `AIza[0-9A-Za-z_-]{35}`, `sk-[A-Za-z0-9]{20,}`, `-----BEGIN (RSA|OPENSSH|EC|PRIVATE) KEY-----`) via `write_file`/`edit_file`.
- **`redact-secrets.mjs` (`PostToolUse`)**: Inspects `payload.result` (available in Antigravity App `v2.38.0+` and CLI `v1.5.22+`). If a secret pattern appears in tool output, replaces the entire output via `overwriteResult` (setting `overwriteResult` is only emitted when redaction occurs; otherwise emit `{}`).

```javascript
// .agents/scripts/redact-secrets.mjs
import fs from "node:fs";

try {
  const payload = JSON.parse(fs.readFileSync(0, "utf8"));
  const result = payload?.result ?? "";
  if (!result) {
    process.stdout.write("{}");
    process.exit(0);
  }

  const secretPatterns = [
    /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g,
    /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
    /\bAKIA[0-9A-Z]{16}\b/g,
    /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    /\bsk-(?:proj-)?[A-Za-z0-9\-_]{20,}\b/g,
    /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g
  ];

  let redacted = result;
  let changed = false;
  for (const re of secretPatterns) {
    if (re.test(redacted)) {
      changed = true;
      redacted = redacted.replace(re, "[REDACTED_BY_POST_TOOL_HOOK]");
    }
  }

  process.stdout.write(changed ? JSON.stringify({ overwriteResult: redacted }) : "{}");
} catch {
  process.stdout.write("{}");
}
```

#### C. `PreInvocation` — Debounced Context Injection (`invocationNum == 0` Only)

Because `PreInvocation` runs before **every** model call inside a turn (10 tool rounds = 11 calls) and `injectSteps` persists in conversation history, gate turn reminders on `invocationNum === 0` or deduplicate via `artifactDirectoryPath/scratch/.hook_state.json`. Output **must** match `PreInvocationHookResult` strictly:

```javascript
// .agents/scripts/pre-invocation-debounce.mjs
import fs from "node:fs";

try {
  const payload = JSON.parse(fs.readFileSync(0, "utf8"));
  if (payload.invocationNum !== 0) {
    process.stdout.write(JSON.stringify({ injectSteps: [], terminationBehavior: "" }));
    process.exit(0);
  }
  process.stdout.write(JSON.stringify({
    injectSteps: [
      {
        systemMessage: {
          systemMessage: "Invariant reminder: Run verification via `proto run moon -- ...` and never modify `archived/`."
        }
      }
    ],
    terminationBehavior: ""
  }));
} catch {
  process.stdout.write("{}");
}
```

#### D. `Stop` — Verification Gate Before Completion (`.agents/scripts/stop-verify-gate.mjs`)

- **Loop protection is mandatory:** Only enforce verification when:
  1. `terminationReason === "NO_TOOL_CALL"` (don't trap `USER_CANCELED`, `ERROR`, `MAX_INVOCATIONS`, or `MAX_TOKEN_BUDGET_EXCEEDED`),
  2. `fullyIdle === true` (don't interrupt pending background subagents/tasks), and
  3. `continuationActive === false` (prevents infinite continuation loops when a `Stop` hook already forced one audit pass this turn).
- Check `git status --porcelain` in `payload.cwd`; if source files are modified, run fast config/workspace validation (or verify a passing test stamp) and return `{"decision": "continue", "reason": "..."}` if checks fail.

```javascript
// .agents/scripts/stop-verify-gate.mjs
import fs from "node:fs";
import { execFileSync } from "node:child_process";

const allowStop = () => {
  process.stdout.write(JSON.stringify({ decision: "allow" }));
  process.exit(0);
};

try {
  const payload = JSON.parse(fs.readFileSync(0, "utf8"));
  if (
    payload.terminationReason !== "NO_TOOL_CALL" ||
    payload.fullyIdle !== true ||
    payload.continuationActive === true ||
    !payload.cwd
  ) {
    allowStop();
  }

  const dirty = execFileSync("git", ["status", "--porcelain"], {
    cwd: payload.cwd,
    encoding: "utf8",
    timeout: 5000
  }).trim();

  if (!dirty) {
    allowStop();
  }

  // Example: validate .agents JSON configs before allowing turn termination
  try {
    execFileSync("proto", ["run", "moon", "--", "run", "kest-monorepo:lint-configs"], {
      cwd: payload.cwd,
      encoding: "utf8",
      timeout: 15000
    });
    allowStop();
  } catch (err) {
    process.stdout.write(JSON.stringify({
      decision: "continue",
      reason: `Workspace has uncommitted changes and \`moon run kest-monorepo:lint-configs\` failed. Fix the failing check and re-verify before stopping.\n${err?.stderr || err?.message}`
    }));
  }
} catch {
  allowStop();
}
```

*(Similarly, for `SessionStart`, emit `{"injectSteps": [{"systemMessage": {"systemMessage": "..."}}]}` to inject branch, `proto status`, and active design doc paths once at conversation startup.)*

---

## 4. Recommended MCP Servers, `settings.json`, & Permissions for `/goal` and `/swarm`

### 4.1 Recommended MCP Servers (`.agents/mcp_config.json` vs Global `~/.gemini/config/mcp_config.json`)

Antigravity supports **Stdio** (`command`, `args`, `env`, `cwd`) and **Streamable HTTP** (`serverUrl` or `url`, `headers`, `oauth`, `authProviderType`). **Legacy HTTP+SSE (`/sse`) is unsupported**—wrap legacy SSE servers with `npx -y mcp-remote <url>`.

| Server | Transport & Endpoint / Command | Key Tools / Capabilities | Loading Policy (`eager` vs Lazy) |
| :--- | :--- | :--- | :--- |
| **`proto` (`proto mcp`)** | **Stdio:** `proto mcp` (verified on `proto 0.62.2` / `rmcp 3.3.0`, MCP `2025-11-25`) | Tools: `get_config`, `install_tool`, `list_tool_versions`, `uninstall_tool`. Resources: `proto://config`, `proto://env`, `proto://tools`. | Lazy (default) — low-frequency toolchain inspection/pinning. |
| **`moon` (`moon mcp`)** | **Stdio:** `proto run moon -- mcp` | Exposes moonrepo workspace project graph, dependency queries, and task execution to agents. | Set `"eager": true` only on read-only query tools if used constantly; keep mutating tasks lazy. |
| **Google Developer Knowledge** | **Marketplace Plugin** (`google-developer-knowledge`) or Streamable HTTP with `authProviderType: "google_credentials"` | `search_documents`, `get_documents`, `answer_query` across Antigravity, Cloud, Gemini, Firebase, Android docs. Pair with `retrieving-developer-knowledge` skill. | Lazy (default). |
| **GitHub Official MCP** | **Streamable HTTP:** `https://api.githubcopilot.com/mcp/` (OAuth or `Authorization: Bearer ...` / Marketplace GitHub plugin) | Repo code search, PRs, issues, GitHub Actions workflow runs, Dependabot/code-scanning alerts. | Keep `enabledTools` scoped to needed read/PR tools; mark read-only PR/issue tools lazy to protect the 20k customization budget. |
| **Context7 (`@upstash/context7`)** | **Streamable HTTP:** `https://mcp.context7.com/mcp` (`Authorization: Bearer ...`) | `resolve-library-id`, `query-docs` for live, version-pinned third-party library docs (prevents API hallucinations). | Lazy (default). |

#### Example `.agents/mcp_config.json` (Workspace-Scoped, Non-Secret)

Keep API keys and personal tokens out of committed `.agents/mcp_config.json` (store personal tokens in `~/.gemini/config/mcp_config.json`, or use plugin `variables` / OAuth):

```json
{
  "mcpServers": {
    "proto": {
      "command": "proto",
      "args": ["mcp"],
      "enabledTools": ["get_config", "list_tool_versions"],
      "timeoutSeconds": 60
    },
    "moon": {
      "command": "proto",
      "args": ["run", "moon", "--", "mcp"],
      "timeoutSeconds": 180
    }
  }
}
```

> **Token-Budget Tip:** Antigravity caches lazy MCP tool schemas to `<app-data-dir>/mcp/<serverName>/<toolName>.json` and lists only tool names in the prompt. Reserve `"eager": true` strictly for 2–4 high-frequency tools so you don't crowd out skills inside the shared **20,000-token customization budget**.

### 4.2 Hardened `~/.gemini/antigravity-cli/settings.json` for Autonomous `/goal` & `/swarm`

For unattended or semi-autonomous `/goal` and `/swarm` execution, combine **`agentMode: "auto"`**, the native **OS Terminal Sandbox** (Linux namespaces, macOS `sandbox-exec`, Windows 11 24H2+ AppContainer), and explicit **`Deny > Ask > Allow`** rules:

```json
{
  "agentMode": "auto",
  "enableTerminalSandbox": true,
  "toolPermission": "proceed-in-sandbox",
  "artifactReviewPolicy": "asks-for-review",
  "allowNonWorkspaceAccess": false,
  "orchestrator": {
    "planner": "Gemini 3.1 Pro",
    "executor": "Gemini 3.6 Flash"
  },
  "usageIndicators": ["context", "quota", "reset"],
  "permissions": {
    "deny": [
      "command(rm -rf)",
      "command(regex:rm -rf( .*)?)",
      "command(sudo)",
      "command(regex:curl .*\\|\\s*(sh|bash).*)",
      "write_file(.git/)",
      "write_file(.env)",
      "read_file(~/.ssh)",
      "read_file(~/.aws)"
    ],
    "ask": [
      "command(git push)",
      "command(regex:git push( .*)?)",
      "command(proto uninstall)",
      "mcp(github/merge_pull_request)",
      "mcp(proto/uninstall_tool)"
    ],
    "allow": [
      "command(git status)",
      "command(git diff)",
      "command(regex:git (status|diff|log)( .*)?)",
      "command(regex:proto (status|run .*))",
      "command(regex:moon (query|run|ci)( .*)?)",
      "mcp(proto/get_config)",
      "mcp(proto/list_tool_versions)",
      "read_url(antigravity.google)",
      "read_url(moonrepo.dev)",
      "read_url(github.com)"
    ]
  }
}
```

#### Crucial Permission & Sandbox Mechanics
1. **Precedence Is Strict (`Deny > Ask > Allow`):** Any rule in `deny` overrides `auto` mode, `allow`, and even `--dangerously-skip-permissions`-style flows; `ask` overrides `allow`.
2. **Windows Shell Exact-Match Rule (`v1.5.8+` CLI / `v2.33.0+` App):** On PowerShell, `pwsh`, and `cmd.exe`, Antigravity disables prefix matching and requires a **full-line exact match**—so `command(git)` will *not* match `git status` on Windows. Always pair Windows rules with `regex:` (e.g., `command(regex:git( .*)?)` or `command(regex:rm -rf( .*)?)`).
3. **POSIX Anti-Hijack Exact-Match Fallback:** On POSIX shells, commands containing `$(...)`, backticks, `<(...)`, `{a,b}`, `git -c core.pager=...`, or execution-hijacking env vars (`PATH`, `HOME`, `LD_*`, `PYTHONPATH`, `NODE_OPTIONS`, `GIT_SSH_COMMAND`) disable prefix matching and fall back to **Ask** unless matched by full-line `regex:`.
4. **Network Allowlist Coupling:** Sandboxed commands start with **no outbound network access**; domains added to `read_url(...)` are compiled directly into the sandbox's outbound network allowlist (separate from `execute_url` / `download_url`, which govern the `/browser` subagent and isolate `localhost:<port>`).
5. **Ergonomics for `/goal` and `/swarm` Loops:**
   - **Pre-plan first:** Run `/plan` or `/grill-me` (or `/egm:egm-brainstorm` → `egm-draft` → `egm-review`) *before* launching `/goal`, then pass concrete exit criteria (`moon run :test exits 0`, zero console errors in `/browser`).
   - **Manage context & approvals:** Use `/compact <next-step>` between milestones, `/schedule` for progress check-ins, `/swarm board` (`Alt+S`) to watch worker traffic, `Alt+J` to jump to a subagent awaiting approval, `Ctrl+K` for fast-path inline approval, and `/btw` for read-only side questions that don't pollute context.
   - **Watch quota in `/swarm`:** Every swarm worker is an independent agent; if a worker hits quota it pauses (does not auto-resume on quota refresh) until a new board post, model switch, or direct `@worker` message wakes it.

---

## 5. Cross-Harness Config Parity Matrix (2026)

When teams collaborate across Antigravity, Claude Code, Codex CLI, Cursor, Windsurf (Devin Desktop), Cline, and GitHub Copilot, drift between proprietary config files quickly breaks invariants.

| Harness | Primary Instruction File | Scoped / Modular Rules | Skills / Workflows | MCP Config Location | Subagents / EGM Support |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Google Antigravity** (App, CLI `agy`, IDE ext) | `AGENTS.md` and/or `GEMINI.md` (cumulative upward to `.git`/`.jj` root; 24 KB/file, 20k token budget) | `.agents/rules/*.md` (`trigger: always_on \| model_decision \| glob \| manual`, `globs:`, `description:`) + `.agents/rules.json` | `.agents/skills/<name>/SKILL.md` (plus `~/.gemini/config/skills/`, `~/.agents/skills/`). **Workflows deprecated** in favor of skills. | `.agents/mcp_config.json` (workspace), `~/.gemini/config/mcp_config.json` (global); Stdio & Streamable HTTP | `.agents/agents/*.md`, `invoke_subagent`, `/swarm`, `/boost`, `/teamwork`. **EGM v0.2.0 fully supported** on App, CLI, IDE ext (not standalone IDE). |
| **Claude Code** | `CLAUDE.md` (loads `AGENTS.md` only if no `CLAUDE.md`, or import via `@AGENTS.md`) | `.claude/rules/*.md` (optional YAML `paths:` glob array frontmatter) | `.claude/skills/<name>/SKILL.md` (and legacy `.claude/commands/*.md`) | `.mcp.json` (workspace), `~/.claude.json` (`mcpServers`) | `.claude/agents/*.md` via `Agent` (`Task`) tool, up to 3 nesting levels; `omitClaudeMd: true` isolates EGM reviewers. |
| **OpenAI Codex CLI** | `AGENTS.md` (repo root + subdirs + `~/.codex/AGENTS.md`) | Nested directory `AGENTS.md` files (walks from root to CWD); `.codex/config.toml` profiles | `.codex/skills/*/SKILL.md` & `.agents/skills/*/SKILL.md` (also legacy `~/.codex/prompts/*.md`) | `.codex/config.toml` (`[mcp_servers.<name>]`) | Native spawn/wait tools (`fork_context: false` / `fork_turns: "none"`). **EGM v0.2.0 supported** via `.codex-plugin/plugin.json` & `.agents/plugins/marketplace.json`. |
| **Cursor** | `AGENTS.md` (supported) + `.cursor/rules/` | `.cursor/rules/*.mdc` (`alwaysApply: true\|false`, `globs:`, `description:`) — legacy `.cursorrules` deprecated | `.cursor/skills/` / `.agents/skills/` (open Agent Skills standard) | `.cursor/mcp.json` (workspace), `~/.cursor/mcp.json` (global) | Background / composer subagents; Antigravity extension can also run inside Cursor. |
| **Windsurf / Devin Desktop** *(renamed 2026-06-02)* | `AGENTS.md` + rules directories | `.windsurf/rules/*.md` / `.devin/rules/*.md` (`trigger: always_on \| model_decision \| glob \| manual`, `globs:`) — legacy `.windsurfrules` deprecated | `.windsurf/workflows/*.md` (Devin CLI routes `/egm-*` via rules) | `~/.codeium/windsurf/mcp_config.json` (or Devin MCP settings) | Devin Local read-only subagent profile; **EGM experimental** workspace routing (no skill text duplication). |
| **Cline** | `.clinerules` (file or directory) + `AGENTS.md` fallback | `.clinerules/*.md` or `.cline/rules/*.md` (modular Markdown files combined at runtime; optional glob/description frontmatter) | `.clinerules/workflows/` | `cline_mcp_settings.json` (VS Code global storage) | Plan/Act modes + custom rule toggles in UI. |
| **GitHub Copilot** | `.github/copilot-instructions.md` (plus `AGENTS.md` support in Copilot Coding Agent) | `.github/instructions/*.instructions.md` (`applyTo: "src/**/*"`) | `.github/prompts/*.prompt.md` / Agent Skills | `.vscode/mcp.json` (VS Code) / GitHub Coding Agent repo MCP settings | Copilot Coding Agent (GitHub Actions / cloud worker) + custom `.github/agents/*.agent.md`. |

### 5.1 Single-Source-of-Truth Synchronization Strategy (Zero Drift)

1. **Make `AGENTS.md` + `.agents/` the Canonical Source:** Store all repository invariants in root `AGENTS.md` (kept concise, `< 10 KB`) and modular workflows in `.agents/skills/*/SKILL.md` (the open Agent Skills standard read natively by Antigravity, Codex, Cursor, and Copilot/Claude adapters).
2. **Thin Shim Files for Tool-Specific Entry Points:**
   - **`CLAUDE.md`**: Minimal shim containing `@AGENTS.md` plus Claude-only hook/tool notes (so Claude Code loads `AGENTS.md` automatically without duplicating text).
   - **`GEMINI.md`**: Omit if `AGENTS.md` suffices (Antigravity reads `AGENTS.md` natively), or use `GEMINI.md` strictly for Antigravity-only `@[label](...)` includes and `/browser` / `/swarm` guidance.
   - **`.github/copilot-instructions.md`**: Either symlink/copy from `AGENTS.md` or hold a concise summary referencing `AGENTS.md`, while keeping path-specific rules in `.github/instructions/*.instructions.md` (`applyTo:`) aligned with `.agents/rules/*.md` (`globs:`).
   - **`.cursor/rules/*.mdc` & `.clinerules/*.md`**: Generate or validate via a `moon` task (`moon run kest-monorepo:sync-agent-rules`) rather than hand-editing duplicates.
3. **One-Command Migration Into Antigravity:** Developers coming from Claude Code, Codex, or Cursor can run `/migrate-agent-settings` in the Antigravity App (or `agy plugin import claude`) to generate a reversible `~/.gemini/config/plugins/migrated-settings/` bundle—automatically translating `.cursor/rules/*.mdc` frontmatter (`alwaysApply`/`globs`/`description`), Codex `config.toml` `[mcp_servers.*]`, and Claude `~/.claude/commands/*.md` without touching existing tool configs.
