# Kest v2 Agent Harness, Coding Agent & Protocol Integration Analysis (2026)

> **Scope:** Comprehensive survey of major 2026 application agent frameworks, autonomous coding agents/IDE harnesses, and interoperability/observability protocols, mapped onto **Kest v2** (`kest-kernel`, `kest-runtime`, `kest-cli`, plus `v2.1+` `kest-vault`, `kest-sandbox`, and Envoy-backed `kest-gateway`).  
> **Normative Precedence:** [`KEST-V2-REQUIREMENTS.md`](../redesign/KEST-V2-REQUIREMENTS.md) is the **sole normative specification** for Kest v2; this companion research document summarizes ecosystem seams and integration patterns.  
> **Companion Log:** [`ACTOR-CRITIC-LOG.md`](../redesign/ACTOR-CRITIC-LOG.md)  
> **Delivery Framing:** This survey covers the **full target ecosystem** across `v2.0 MVP` (focused wedge), `v2.0.x` (fast-follow polyglot & adapters), and `v2.1+` (vault, OS sandboxes, Envoy/A2A mesh). Every table and section explicitly tags its delivery tier.  
> **Date:** December 2026

---

## 1. Executive Summary & Architectural Fit

In 2026, agentic AI has converged around two execution topologies:
1. **Runtime Application Agents** (LangGraph `[v2.0 MVP]`; Google ADK, OpenAI Agents SDK, PydanticAI, AWS Strands, Claude Agent SDK, Antigravity SDK, Vercel AI SDK `[v2.0.x]`; CrewAI, AG2, LlamaIndex Workflows `[v2.1+]`) running inside backend services and orchestrating tools, subagents, and external APIs.
2. **Autonomous Coding Agents & IDE Harnesses** (Google Antigravity, Claude Code `[v2.0 MVP]`; OpenAI Codex CLI, Cursor, Windsurf, Cline/Roo/Kilo, GitHub Copilot, OpenCode `[v2.0.x]`; Aider, OpenHands `[v2.1+]`) executing shell commands, editing files, and invoking MCP servers on developer machines or cloud runners.

Across both worlds, three universal security and governance gaps persist:
- **Prompt instructions are probabilistic, not security boundaries.** Every major coding agent added deterministic lifecycle hooks (`PreToolUse`, `beforeShellExecution`, `tool.execute.before`) in 2025–2026 precisely because models ignore `.cursorrules`/`CLAUDE.md`/`AGENTS.md` under prompt injection.
- **Credentials and raw PII/secrets leak into LLM contexts and sandboxes.** Agents still pass raw API keys via MCP `env` blocks or ingest unredacted database/API responses directly into prompt context.
- **Audit trails are fragmented and unsigned.** Existing logs are either mutable local files, sampled OpenTelemetry traces (dropping audit events under head/tail sampling), or framework-locked telemetry with no cryptographic delegation lineage across MCP/A2A hops.

**Kest v2** becomes the **Zero Trust Execution & Data Control Plane** across this ecosystem without requiring framework rewrites, by leveraging four core capabilities aligned with [`KEST-V2-REQUIREMENTS.md`](../redesign/KEST-V2-REQUIREMENTS.md):
1. **Constant-Size Wire Tip + Bounded Stateless Capability (`REQ-PROTO-01/02`, `REQ-OBS-02`)**: A `≤ 640 B` signed **Lineage Tip Envelope** (`Kest-Lineage`, short keys `(v, tid, rh, th, lr, exp)` + compact JWS `sig`, cardinality-1 `th` `tip_hash`, unpadded base64url encodings) paired with a `≤ 4 KB` signed **Capability Token** (`Kest-Cap`, compact JCS JSON array of `1` `policy_authorities` root grant + `≤ 3` uncheckpointed immutable `workload_signer` caveat links, checkpointed/re-minted via sans-IO `CheckpointRequired` / `PolicyAuthoritySigner` at `3` links or `> 3,500 B`, with `lineage_tip_hash`, `delegatee` principal matching, O(1) `act` summary, and per-link delta `added_taints` folded left-to-right into `≤ 16` coalesced `(label, origin_entry_id)` taint instances for stateless verification) while full RFC 8785 JCS + Ed25519/ES256 `KestEntry` DAGs stream to an unsampled `JSONL` (`O_APPEND`) `LineageStore` (`v2.0 MVP`; `SQLite`/`Postgres`/`S3 WORM` in `v2.1+`).
2. **Protocol-Boundary Egress PEP (`REQ-BOUND-01/02/03`)**: `kest mcp-proxy` (`v2.0 MVP`, Stdio + stdio-bridged `--upstream-http` with static `Bearer` & `Policy::none()` redirect ban) and **100% daemonless** `kest hook <harness>` evaluate 4-tier Cedar ABAC (`Enterprise → Platform → Application → Function`), inject credentials from `env://`, `op://`, or OS `keyring` (headless Linux uses `env://`/`op://`) only to pinned HTTPS origins or pinned `(executable_path, executable_sha256, normalized_argv, entrypoint_or_lockfile_sha256)` stdio launchers (rejecting `npx -y`/unpinned `uvx`), propagate coalesced taints via companion-`.lock`-guarded atomic `.tip.json` (`last_active_ms` TTL + `closed` flag, initialized on `SessionStart`/`PreInvocation` and closed on `Stop`/`SessionEnd`) + companion-`.lock`-guarded forward (`hitl_approval_jws?`)/`session_hash`-keyed return FIFO handoff records, and apply best-effort `gitleaks`-style boundary redaction.
3. **Lineage-Bound Data Sealing (`REQ-BOUND-04`, `v2.1+`)**: `kest-vault` (`HandleVault`) seals sensitive tool outputs at the boundary and returns `(handle_id, safe_view)` to the LLM—simultaneously preventing PII/secret exfiltration and reducing context window token bloat.
4. **Pure-Data Polyglot Kernel (`REQ-ARCH-03`, `NFR-02`)**: `kest-kernel` (Rust + PyO3 in `v2.0 MVP`; N-API/WASM in `v2.0.x`; Go in `v2.1+`) keeps in-process Cedar policy + JWS signing at **p99 ≤ 0.5 ms** (`kest-runtime`/`kest mcp-proxy`) and **100% daemonless** cold `kest hook` execution at **p99 ≤ 5 ms** (`< 1 ms` O(1) file-locked tip read; optional `kestd` warm cache deferred to `v2.1+`), with zero FFI callbacks.

```mermaid
flowchart LR
    subgraph Harnesses["2026 Agent Harnesses"]
        CA["Coding Agents<br/>([v2.0 MVP] Antigravity, Claude Code · [v2.0.x] Codex, Cursor, Windsurf, Cline, Copilot, OpenCode)"]
        APP["App Agent Frameworks<br/>([v2.0 MVP] FastAPI/HTTPX + LangGraph · [v2.0.x] Tier-2 · [v2.1+] Tier-3)"]
        SBX["Sandboxed Runners<br/>([v2.1+] Aider, OpenHands, kest-sandbox)"]
    end

    subgraph KestSeams["Zero-Friction Kest v2 Seams"]
        HOOK["kest hook &lt;harness&gt;<br/>(100% Daemonless Rust · v2.0 MVP)"]
        ADAPT["kest-runtime &amp; Adapters<br/>(Middleware / Callbacks / Capabilities)"]
        PROXY["kest mcp-proxy<br/>(Stdio &amp; Stdio-Bridged --upstream-http)"]
        TPROXY["ToolProxy IPC (v2.1+)"]
    end

    subgraph ControlPlane["Kest v2 Control &amp; Data Plane"]
        PEP["4-Tier Cedar PEP (v2.0 MVP)<br/>env:// / op:// / keyring + Sync Challenge HITL"]
        HV["kest-vault HandleVault (v2.1+) &amp; Envoy kest-gateway (v2.2)"]
        KERN["kest-kernel (Rust + PyO3 MVP)<br/>&lt;=640B Tip + &lt;=4KB Cap + Lattice"]
        STORE["LineageStore (JSONL O_APPEND MVP) + OTel GenAI"]
    end

    CA -->|"PreToolUse / PostToolUse"| HOOK
    CA -->|"MCP Config"| PROXY
    APP -->|"Thin Adapter"| ADAPT
    APP -->|"HTTP / MCP / A2A"| PROXY
    SBX -->|"Zero-Egress IPC"| TPROXY

    HOOK --> PEP
    ADAPT --> PEP
    PROXY --> PEP
    TPROXY --> PROXY
    PROXY -.->|"v2.1+ / v2.2"| HV

    PEP <--> KERN
    KERN --> STORE
```

---

## 2. Master Integration Matrix (MVP Wedge vs. Target Ecosystem Rollout)

### 2.1 Application Agent Frameworks

| Harness | Delivery Tier | Primary Interception Seam(s) | Blocking / Rewrite Support | MCP Support | Recommended Kest v2 Pattern | Top Pitfall |
|---|---|---|---|---|---|---|
| **FastAPI / HTTPX Core** | **`Tier 1 [v2.0 MVP]`** | ASGI middleware (`KestMiddleware`), `httpx` transport, `@runtime.guard` | HTTP 403 / typed exception; header injection/verification | N/A (HTTP transport) | `kest-runtime` ASGI + `httpx` transport (`REQ-PROTO-04`) | Accepting `kest.*` claims from unsigned W3C `baggage` instead of `Kest-Cap` + verified OIDC JWT (`REQ-PROTO-03`) |
| **LangGraph** | **`Tier 1 [v2.0 MVP]`** | `wrap_tool_call`, `wrap_model_call`, `before_model`/`after_model`, `StateGraph` + `interrupt()` | Block, mutate `ToolCallRequest`, fallback, async HITL `interrupt()` | `langchain-mcp-adapters` | `kest-runtime[langgraph]` middleware + `Lineage.merge()` reducer + `kest mcp-proxy` | Async `contextvars` loss in parallel `Send` / `ThreadPoolExecutor` fan-out (`REQ-PROTO-05`) |
| **Google ADK** | **`Tier 2 [v2.0.x]`** | `before_tool_callback`, `after_tool_callback`, `before_model_callback`, Runner **Plugins** | Return `dict` skips tool; `after_tool_callback` rewrites output | Native `McpToolset` (Stdio/Streamable HTTP) | Runner-level `KestADKPlugin(BasePlugin)` (global across subagents) | Inline agent callbacks bypassed by `sub_agents` unless registered as a Runner Plugin |
| **OpenAI Agents SDK** | **`Tier 2 [v2.0.x]`** | `@input_guardrail`, `@output_guardrail`, **Tool Guardrails**, `RunHooks` / `AgentHooks`, `Handoff` | Tripwire exception halts loop; tool guardrail blocks pre/post | Native `mcp_servers` + `mcp_config` | `KestToolGuardrail` + `KestRunHooks` + handoff capability attenuation | Parallel input guardrails (`run_in_parallel=True`) race LLM call before tripwire fires |
| **PydanticAI** | **`Tier 2 [v2.0.x]`** | `AbstractCapability.register_hooks` (`before_run`, `before_tool_call`, `after_tool_call`) | Forward `before_*`, reverse `after_*` unwinding; raise to veto | Native `MCPServerStdio` / `MCPServerHTTP` | `KestCapability(AbstractCapability)` + `prepare_tools` filtering | Dynamic `RunContext.deps` requires reading per-run `KestRuntime` scope from `ctx.deps` |
| **AWS Strands Agents** | **`Tier 2 [v2.0.x]`** | `HookProvider` / `HookRegistry` (`BeforeToolCallEvent`, `AfterToolCallEvent`, `BeforeModelCallEvent`) | Modify parameters, cancel, or native `event.interrupt()` (HITL) | Native MCP client + Bedrock Guardrails | `KestStrandsHookProvider` mapping `require_hitl` → `event.interrupt()` | Interrupt/resume replay must verify signed `hitl_approvers` `KestEntry` without duplicating `entry_id` |
| **Claude Agent SDK & Antigravity SDK** | **`Tier 2 [v2.0.x]`** | Claude `options.hooks` + `can_use_tool`; Antigravity `DecideHook`/`TransformHook` | `PreToolUse` / `DecideHook` (`modified_args`) | Native SDK MCP client | `kest-runtime[claude-agent]` / `kest-runtime[antigravity]` | `can_use_tool` skipped under `bypassPermissions`; enforce policy in `options.hooks` (`PreToolUse`) |
| **Vercel AI SDK** | **`Tier 2 [v2.0.x]`** | `wrapLanguageModel` (`LanguageModelMiddleware`), tool `execute` wrapper, `@ai-sdk/mcp` | Throw/return structured denial in wrapped `execute`; redact in `wrapStream` | `createMCPClient` (`@ai-sdk/mcp`) | `@kest/vercel-ai` (`kest-kernel` N-API/WASM) + `stopWhen` budget binding | `streamText` interleaves chunks & tool calls; enforce redaction/sealing at tool boundary |
| **CrewAI** | **`Tier 3 [v2.1+]`** | `@before_tool_call`, `@after_tool_call`, `@on` registry, `ToolCallHookContext` | Return `False` / raise aborts; mutates `tool_input` in-place | Native MCP tool adapters | Scoped `KestCrewHooks` per `Crew.kickoff_async()` | Global decorator registration leaks state across tenants (`REQ-ARCH-02`) |
| **AutoGen / AG2** | **`Tier 3 [v2.1+]`** | Core `DefaultInterventionHandler.intercept_message`; AG2 `Middleware` / `HaltCheckMiddleware` | Drop/reject message in `intercept_message`; halt execution | `autogen_ext.tools.mcp.mcp_server_tools` | `KestInterventionHandler` (Core) / `KestMiddleware` (AG2) | Async actor mailboxes decouple `contextvars`; carry `Kest-Lineage`/`Kest-Cap` in message metadata |
| **LlamaIndex Workflows** | **`Tier 3 [v2.1+]`** | `@step(Context)`, `workflows` `withTraceEvents`, `BaseEventHandler` / `SpanHandler`, tool wrappers | Event rejection in step wrapper; tool wrapper throws/blocks | `llama-index-tools-mcp` | `KestWorkflowMixin` (`ctx.store`) + `KestToolWrapper` + `Lineage.merge()` | Concurrent `@step` fan-out overwrites single `tip_hash` in `ctx.store` unless merged explicitly |

### 2.2 Coding Agents & IDE Harnesses (`v2.0 MVP` vs. Target Ecosystem Rollout)

| Harness | Delivery Tier | Config File(s) | Hook Events / Seams | Blocking Contract | MCP Config | Recommended Kest v2 Pattern |
|---|---|---|---|---|---|---|
| **Google Antigravity** (`agy`, IDE, App) | **`[v2.0 MVP]`** | `.agents/hooks.json`, `~/.gemini/config/hooks.json` | `SessionStart`, `PreInvocation`, `PreToolUse`, `PostToolUse`, `PostInvocation`, `Stop` (`"write_file\|edit_file"`, `"call_mcp_tool\|mcp_.*"`, `".*"`) | **Exit `0` + JSON `{"decision":"deny","reason":"..."}`** (user hooks fail-open on crash!) | `.agents/mcp_config.json`, `~/.gemini/config/mcp_config.json` | Self-contained `kest hook antigravity` (typed Rust ProtoJSON) + `kest mcp-proxy` |
| **Claude Code** | **`[v2.0 MVP]`** | `.claude/settings.json`, `/etc/claude-code/managed-settings.json` | `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PostToolUseFailure`, `PermissionRequest`, `Stop`, `SessionEnd` | **Exit `2`** (stderr reason) or JSON `allow`/`deny`/`ask` | `.mcp.json`, `~/.claude.json` (`mcp__<srv>__<tool>`) | Self-contained `kest hook claude-code` + `managed-settings.json` (`allowManagedHooksOnly`) + `kest mcp-proxy` |
| **OpenAI Codex CLI** | **`[v2.0.x]`** | `.codex/hooks.json`, `config.toml`, `requirements.toml` | `PreToolUse`, `PostToolUse`, `PermissionRequest`, `PreModelRequest` | **Exit `2`** blocks; JSON stdout | `codex mcp add` / `config.toml` / `requirements.toml` | `kest hook codex` + `kest mcp-proxy` + `sandbox_mode="workspace-write"` |
| **Cursor** | **`[v2.0.x]`** | `.cursor/hooks.json`, `~/.cursor/hooks.json` | `preToolUse`, `postToolUse`, `beforeShellExecution`, `beforeMCPExecution` | **Exit `2`** or JSON deny (`"failClosed": true` needed) | `.cursor/mcp.json`, `~/.cursor/mcp.json` | `kest hook cursor` (`failClosed: true`) + `kest mcp-proxy` |
| **Windsurf (Cascade)** | **`[v2.0.x]`** | `.windsurf/hooks.json`, `~/.codeium/windsurf/hooks.json` | `pre_run_command`, `post_run_command`, `pre_mcp_tool_use`, `pre_write_code`, `pre_read_code` | **Exit `2`** blocks and surfaces message in Cascade UI | `~/.codeium/windsurf/mcp_config.json` | `kest hook windsurf` + `kest mcp-proxy` (workspace resolution via `roots/list`) |
| **Cline / Roo Code / Kilo** | **`[v2.0.x]`** | `.clinerules/hooks/{PreToolUse,PostToolUse}` (executable, no ext) | `PreToolUse`, `PostToolUse`, `TaskStart`, `APIRequestStart` | **Exit `0` + JSON `{"cancel": true, "errorMessage": "..."}`** | `cline_mcp_settings.json` / `.roo/mcp.json` | `kest hook cline` thin shim scripts + `kest mcp-proxy` |
| **GitHub Copilot** | **`[v2.0.x]`** | `.github/hooks/*.json` (default branch), `.vscode/mcp.json` | `preToolUse`, `postToolUse`, `postToolUseFailure`, `SessionStart` | JSON deny directive on `stdout` | Repo/Org MCP config + Agent Firewall | `kest hook copilot` in `.github/hooks/kest.json` + `kest mcp-proxy` |
| **OpenCode** | **`[v2.0.x]`** | `.opencode/opencode.json`, `.opencode/plugins/*.ts` | `tool.execute.before`, `tool.execute.after` (JS/TS Plugin API) | **Throw `Error`** in `tool.execute.before`; mutate `output.args` | `opencode.json` `"mcp": {...}` | `@kest/opencode-plugin` (`kest-kernel` N-API/WASM) + `kest mcp-proxy` |
| **OpenHands** | **`[v2.1+]`** | `.openhands/hooks.json`, SDK `SecurityAnalyzer`, `ActionExecutionServer` | `pre_tool_use`, `post_tool_use`, `stop`, `SecurityAnalyzer` risk score | Hook block / `ConfirmRisky` HITL pause | `mcp_config` (`_create_mcp_action_type`) | `kest-sandbox` (`Docker`/gVisor + `ToolProxy` → `kest mcp-proxy` in `v2.1`) + `KestSecurityAnalyzer` (`v2.2`) |
| **Aider** | **`[v2.1+]`** | `.aider.conf.yml`, CLI flags `--lint-cmd`, `--test-cmd` | **No native tool hooks** (git/lint/test lifecycle only) | Non-zero `--lint-cmd` / `--test-cmd` triggers fix loop | Community `aider-mcp-server` / external wrapper | `kest exec` (`bubblewrap`/`srt`/Docker) + `ToolProxy` → `kest mcp-proxy` (`v2.1`) + git `kest verify` |

---

## 3. Core Kest v2 Universal Integration Primitives

Four reusable integration primitives deliver ~85% of ecosystem coverage with minimal duplicated code:

### Primitive A: `kest mcp-proxy` (`[v2.0 MVP]`, Zero-Code-Change Protocol Boundary)
Every coding agent and almost every application framework supports **MCP**. Instead of configuring agents to talk directly to raw MCP servers with raw API tokens in `env` or `headers`:
- `kest init --mcp` rewrites `.mcp.json` / `.agents/mcp_config.json` so each server spawns `kest mcp-proxy` as a **local stdio subprocess** (`--upstream-stdio` for local servers, or `--upstream-http https://...` for **stdio-bridged remote Streamable HTTP**). Avoiding pre-bound local HTTP ports in `v2.0 MVP` eliminates same-UID local port hijacking and IDE OAuth 2.1 localhost callback collisions (`REQ-BOUND-01`).
  ```json
  {
    "command": "kest",
    "args": ["mcp-proxy", "--server-id", "github", "--upstream-http", "https://api.githubcopilot.com/mcp/"]
  }
  ```
- **Delegated Credentials (`env://`, `op://`, OS `keyring`) & Launcher Pinning**: `kest mcp-proxy` reads credentials directly from OS `keyring` / `op://` / `env://` (headless Linux uses `env://`/`op://`; zero `GetSecret` IPC RPCs). `--upstream-http` supports static `Bearer` tokens in `v2.0 MVP` (OAuth 2.1 PKCE passthrough in `v2.0.x`/`v2.1+`) and **disables ALL HTTP redirects (`Policy::none()`)**; `--upstream-stdio` pins secret injection strictly by **`(executable_path, executable_sha256, normalized_argv, entrypoint_or_lockfile_sha256)`**, rejecting mutable auto-fetchers (`npx -y`, `npx --yes`, `npm exec`, `bunx`, `pipx run`, unpinned `uvx`, `deno run <url>`) by default, scoped to `(workspace_root, server_id, upstream_origin)` (falling back to MCP `roots/list`).
- **Method Coverage, Handoff & Output Hygiene**: Governs **`tools/call`**, **`resources/read`**, and **`sampling/createMessage`** against 4-tier Cedar ABAC, applies `untrusted:mcp:<server>` taints, consumes a companion-`.lock`-guarded forward FIFO handoff `(session_hash, Kest-Lineage, Kest-Cap, ttl_ms, hitl_approval_jws?)` from `PreToolUse` (generous configurable `ttl_ms`, e.g. `300,000 ms`, so Claude Code's built-in MCP `"Allow?"` prompt does not expire `allow`ed forward entries; keyed by `(workspace_root, server_id, bare_tool_name, raw_args_jcs_sha256)` with omitted/`null`/empty args normalized to `{}`), re-verifies any attached `hitl_approval_jws` (`hitl_approvers` signature + `(session_hash, action, input_hash)`) on pop and discards the FIFO entry, pushes a short-TTL companion-`.lock`-guarded return FIFO handoff keyed strictly by **`(session_hash, workspace_root, server_id, bare_tool_name, raw_args_jcs_sha256)`** for `kest hook PostToolUse`, and for `resources/read` / `sampling/createMessage` acquires `flock`/`LockFileEx` on companion **`.kest/state/<session_hash>.tip.lock`** around crash-atomic temp-write + `fsync` + `rename` of the active non-closed `.tip.json` (`!closed` and within `last_active_ms` TTL). Runs best-effort `gitleaks`-style boundary redaction with **`≥ 256 B` overlap-window SSE `data:` frame scanning** (`REQ-BOUND-03`) in `v2.0 MVP` (upgrading to `HandleVault` sealing in `v2.1`), and emits a single outcome-bound `KestEntry` (`REQ-CRYPTO-02`).

### Primitive B: 100% Daemonless Self-Contained `kest hook <harness>` (`[v2.0 MVP]`)
Coding agents invoke shell hooks synchronously on every tool call. Spawning a cold Python interpreter adds 150–400 ms per call; instead:
- `kest hook <harness>` is a **100% daemonless, self-contained compiled Rust binary** embedding `kest-kernel` + `cedar-policy` (~1–3 ms cold start; any optional `kestd` warm cache daemon is deferred to `v2.1+`).
- It initializes `.kest/state/<session_hash>.tip.json` (`"closed": false`) on **`SessionStart`/`PreInvocation`** (so early `resources/read` calls succeed), marks **`"closed": true`** on **`Stop`/`SessionEnd`**, increments per-session `turn_id` on `PreInvocation`/`UserPromptSubmit`, reads/updates `.tip.json` in `< 1 ms` via companion **`.tip.lock`** (`flock`/`LockFileEx`) + temp-write/`fsync`/`rename` (tracking `last_active_ms` TTL), prunes stale forward FIFO entries (`now_ms > expires_at_ms` or prior `turn_id` of `session_hash`, plus explicit removal on Claude `PostToolUseFailure`, preserving parallel active-turn MCP calls) and writes `(session_hash, Kest-Lineage, Kest-Cap, ttl_ms, hitl_approval_jws?)` into companion-`.lock`-guarded FIFO storage on `PreToolUse` (`{}` arg normalization, `300,000 ms` default `ttl_ms`, attaching `hitl_approval_jws` when a single-use approval is consumed), consumes `session_hash`-keyed return FIFO records on `PostToolUse` (failing closed + withholding output via `overwriteResult` in Antigravity or block/stderr in Claude Code + forcing `untrusted:mcp:unmatched` taint and `aborted_unsealed` if missing/expired), evaluates Cedar in-process, and appends directly via `O_APPEND` to `JSONL` `LineageStore`—failing closed if policy/bundle/store validation fails (`REQ-BOUND-02`).
- **Schema Normalization & Non-Blocking Sync HITL**: `kest hook` translates harness-specific stdin JSON into canonical `PolicyInput` (`REQ-POLICY-01`), enforces strict closed stdout ProtoJSON structs for Antigravity, and emits the exact exit code & stdout JSON contract required by the host harness. Synchronous hooks **never block** on `require_hitl`—they emit a signed challenge token (`typ: application/kest-hitl+jws`, carrying `(challenge_id, session_hash, entry_id, action, input_hash, exp)`, satisfied once via `kest approve` using a disjoint `hitl_approvers` key + interactive TTY/OS-keyring confirmation under companion-`.lock`-guarded HITL state and identical `(session_hash, action, input_hash)` computation across `PreToolUse` and `mcp-proxy`) or map to host-native `ask` **strictly for non-MCP native tools** (`Bash`, `Edit`, `Write` in Claude Code when interactive and non-`strict`, tagging `KestEntry.policy_context` with `hitl_mode: "native_ask"` and falling back to `deny` + `kest approve` on `bypassPermissions`/`dontAsk`/`strict`; MCP `require_hitl` always enforces `kest approve`) (`REQ-BOUND-03`).
- **Stage 0 Threat Model Honesty**: Local Stage 0 same-UID hooks and local keys provide non-adversarial guardrails and tamper-evident provenance against accidental LLM misuse/leaks (`strict`/`balanced` packs include Cedar `forbid` self-protection rules); adversarial containment requires org-managed hooks + Stage 2 OS sandboxing (`REQ-BOUND-02`).

### Primitive C: `kest-runtime` & Framework Adapters (`[v2.0 MVP]` Tier 1 → `[v2.0.x]` Tier 2 → `[v2.1+]` Tier 3)
Following `REQ-ARCH-01/02`, thin, zero-global optional adapters wrap an explicit `KestRuntime` instance (`FastAPI`/`HTTPX` + `kest-runtime[langgraph]` in `v2.0 MVP`; Tier-2 Python/TS adapters in `v2.0.x`; Tier-3 in `v2.1+`):
1. Extract/verify incoming OIDC/delegation tokens, `Kest-Lineage` (`≤ 640 B`), and `Kest-Cap` (`≤ 4 KB`) statelessly (`REQ-PROTO-01/03`).
2. Evaluate 4-tier Cedar ABAC before tool/model execution and enforce `PolicyDecision.obligations` (`redact_fields`, `require_hitl`, `add_taint`, `max_ttl`; plus `seal_output` in `v2.1+`) (`REQ-POLICY-03/04`).
3. Preserve `contextvars` across async fan-out and deterministically merge branches via `Lineage.merge()` (`REQ-PROTO-05`, `REQ-CRYPTO-06`, `REQ-TRUST-02`).
4. Record single non-forked outcome-bound `KestEntry` receipts (`allowed_ok`, `allowed_error`, `denied_policy`, `denied_output_validation`, `denied_identity`, `denied_capability`, `aborted_unsealed`) (`REQ-CRYPTO-02`).

### Primitive D: `kest-sandbox` + `kest exec` (`[v2.1+]`)
For harnesses without pre-tool hook APIs (**Aider**) or heavy autonomous execution (**OpenHands**), `kest exec` wraps OS/container sandboxes (**`bubblewrap`**, Anthropic **`srt`**, host **`enableTerminalSandbox`**, Docker/gVisor, E2B, AgentCore, WASM) with `network_access=false` and host secrets stripped (`AWS_*`, `OPENAI_API_KEY`, `KEST_*`), routing `ToolProxy` → **local `kest mcp-proxy` (`v2.1`)** and **cluster Envoy/`kest-gateway` (`v2.2`)** (`REQ-BOUND-05`).

---

## 4. Part I: Application Agent Harnesses (Deep Dive)

### 4.1 LangGraph (`[Tier 1 — v2.0 MVP]`)

- **Exact Interception Seams:**
  1. **Agent Middleware API (`langchain.agents.create_agent`)**: `@wrap_tool_call` (`(request: ToolCallRequest, handler)`), `@wrap_model_call`, and node-style hooks (`before_agent`, `before_model`, `after_model`, `after_agent`).
  2. **Graph & Node Level (`StateGraph`)**: Custom node wrappers, `Command(goto=...)`, and **`interrupt()`** for async HITL pause/resume via `Checkpointer`.
  3. **MCP**: `langchain-mcp-adapters` (`MultiServerMCPClient`).
- **High-Leverage Kest v2 Pattern (`kest-runtime[langgraph]`):**
  - `KestLangGraphMiddleware(runtime: KestRuntime)` implements:
    - `wrap_tool_call`: Builds canonical `PolicyInput` from `(runtime.current_principal(), request.tool_name, request.args, active_taints)`. Evaluates 4-tier Cedar ABAC. On `require_hitl`, triggers LangGraph **`interrupt()`** with a signed Kest challenge `(challenge_id, entry_id, action, input_hash, exp)` (`REQ-BOUND-03`). Executes `handler(request)`, runs boundary redaction (`v2.0 MVP`) or `HandleVault` sealing (`v2.1+`), and signs the single outcome-bound `KestEntry` (`REQ-CRYPTO-02`).
    - `before_model` / `after_model`: Runs boundary redaction checks and tracks `untrusted:*` `(label, origin_entry_id)` taint infection (`REQ-TRUST-02`).
  - Wraps `MultiServerMCPClient` stdio servers through `kest mcp-proxy` or injects `Kest-Lineage` + `Kest-Cap` into HTTP headers (`REQ-PROTO-04`).
- **Adoption Pitfalls:**
  - **Parallel `Send()` / `ThreadPoolExecutor` ContextVar Loss**: `KestLangGraphMiddleware` MUST wrap sync/threadpool `Send()` fan-out with `contextvars.copy_context()` (`REQ-PROTO-05`) and supply a `StateGraph` reducer calling **`Lineage.merge(*branch_tips)`** (`REQ-CRYPTO-06`, `REQ-TRUST-02`).
  - **Checkpoint Replay**: When resuming from `interrupt()`, do not re-sign duplicate `entry_id`s; verify the signed `hitl_approvers` approval `KestEntry` and link it via `parent_ids` (`REQ-CRYPTO-02`).

### 4.2 Google ADK (`[Tier 2 — v2.0.x]`)

- **Exact Interception Seams:**
  1. **Agent-Level Callbacks (`LlmAgent`)**: `before_tool_callback` (returning `dict` short-circuits tool execution), `after_tool_callback`, `before_model_callback`, `after_model_callback`.
  2. **Runner-Level Plugins (`BasePlugin`)**: Registered once on `Runner(plugins=[...])`; intercepts **every** `LlmAgent`, subagent transfer, and tool invocation across the multi-agent tree.
  3. **MCP**: `McpToolset` (`StdioConnectionParams`, `StreamableHTTPConnectionParams`).
- **High-Leverage Kest v2 Pattern (`kest-runtime[adk]`, `v2.0.x`):**
  - Ship a **Runner-level `KestADKPlugin(BasePlugin)`** rather than forcing per-agent callback wiring.
  - In `before_tool_callback`: On deny, return `{"error": "kest_policy_denied", "entry_id": ..., "reason": opaque_agent_reason}` (`REQ-OBS-01`) while recording a signed `denied_policy` `KestEntry`.
  - Store only the `≤ 640 B` `Kest-Lineage` tip + `≤ 4 KB` `Kest-Cap` in `session.state["kest:tip"]` / `["kest:cap"]` so `transfer_to_agent` propagates attenuated capabilities (`REQ-TRUST-04`).
- **Adoption Pitfalls:** Per-agent callbacks are bypassed by `sub_agents=[...]`; Runner-level `BasePlugin` is mandatory, and never store full JWS chains in `session.state` (`REQ-PROTO-01`).

### 4.3 OpenAI Agents SDK (`[Tier 2 — v2.0.x]`)

- **Exact Interception Seams:** `@input_guardrail` / `@output_guardrail` (`GuardrailFunctionOutput(tripwire_triggered=True)`), **Tool Guardrails**, `RunHooks` / `AgentHooks`, `Handoff`, and `mcp_servers`.
- **High-Leverage Kest v2 Pattern (`kest-runtime[openai-agents]`, `v2.0.x`):**
  - `KestRunHooks(runtime)` attenuates capabilities on `on_handoff` (`REQ-TRUST-04`); `KestToolGuardrail` enforces 4-tier Cedar ABAC pre-tool and redacts (`v2.0.x`) / seals (`v2.1+`) outputs post-tool.
- **Adoption Pitfalls:** **Speculative Parallel Input Guardrails** (`run_in_parallel=True`) allow untrusted inputs to reach the LLM before the tripwire fires. Kest's adapter MUST configure **`run_in_parallel=False`** (`V2-P4`).

### 4.4 PydanticAI (`[Tier 2 — v2.0.x]`)

- **Exact Interception Seams:** `AbstractCapability.register_hooks` (`before_run`, `before_tool_call`, `after_tool_call`), `RunContext[DepsT]`, `prepare_tools`, and `MCPServerStdio` / `MCPServerHTTP`.
- **High-Leverage Kest v2 Pattern (`kest-runtime[pydantic-ai]`, `v2.0.x`):** `KestCapability(runtime)` implements `prepare_tools` filtering (hiding disallowed tool schemas before the LLM sees them), enforces `before_tool_call`/`after_tool_call` ABAC, and mirrors OTel correlation (`REQ-OBS-04`).
- **Adoption Pitfalls:** Dynamic per-request identities must resolve `KestRuntime` scope from `ctx.deps` rather than freezing one tenant at `Agent(...)` construction (`REQ-ARCH-02`).

### 4.5 AWS Strands Agents (`[Tier 2 — v2.0.x]`)

- **Exact Interception Seams:** `HookProvider` / `HookRegistry` (`BeforeToolCallEvent`, `AfterToolCallEvent`, `BeforeModelCallEvent`), native **`event.interrupt(name, reason=...)`** (HITL), and IAM/STS + Bedrock Guardrails.
- **High-Leverage Kest v2 Pattern (`kest-runtime[strands]`, `v2.0.x`):** `KestStrandsHookProvider(runtime)` maps `require_hitl` obligations directly onto `event.interrupt("kest_hitl", ...)` (`REQ-BOUND-03`) and links verified `hitl_approvers` resume entries via `parent_ids` (`REQ-CRYPTO-02`).
- **Adoption Pitfalls:** On `event.interrupt()` resume, `BeforeToolCallEvent` re-fires; verify the signed HITL approval token without creating duplicate `entry_id`s.

### 4.6 Claude Agent SDK & Antigravity Python SDK (`[Tier 2 — v2.0.x]`)

- **Claude Agent SDK (`kest-runtime[claude-agent]`, `v2.0.x`)**: Registers `PreToolUse`/`PostToolUse` inside `options.hooks` (which execute first even under `permission_mode="bypassPermissions"` where `can_use_tool` is skipped) and uses `can_use_tool` strictly for async HITL escalation.
- **Antigravity Python SDK (`kest-runtime[antigravity]`, `v2.0.x`)**: Ships `KestDecideHook(DecideHook)` (`modified_args`) and `KestTransformHook(TransformHook)` over `kest-runtime`.

### 4.7 Vercel AI SDK (`[Tier 2 — v2.0.x]`)

- **Exact Interception Seams:** `wrapLanguageModel` (`LanguageModelMiddleware`), `tool({ execute })` wrappers, `stopWhen` loop budgets, `@ai-sdk/mcp`, and `@ai-sdk/otel`.
- **High-Leverage Kest v2 Pattern (`@kest/vercel-ai`, `v2.0.x` via `kest-kernel` N-API/WASM):** `wrapToolsWithKest(tools, runtime)` + `kestLanguageModelMiddleware(runtime)` binding `REQ-BOUND-06` step budgets to `stopWhen`.
- **Adoption Pitfalls:** `streamText` interleaves text chunks and tool calls; enforce redaction/sealing at the tool execution boundary before content enters `streamText`.

### 4.8 Tier-3 Frameworks (`[Tier 3 — v2.1+]`: CrewAI, AutoGen/AG2, LlamaIndex Workflows)

- **CrewAI (`kest-runtime[crewai]`, `v2.1+`)**: Scoped `KestCrewHooks` filtering by explicit `KestRuntime` scope token per `Crew.kickoff_async()` so module-global decorators never leak across tenants (`REQ-ARCH-02`).
- **AutoGen / AG2 (`kest-runtime[ag2]`, `v2.1+`)**: `KestInterventionHandler(DefaultInterventionHandler)` / `KestMiddleware` explicitly attaching `Kest-Lineage` + `Kest-Cap` onto actor message envelopes because `contextvars` do not cross async actor mailboxes.
- **LlamaIndex Workflows (`kest-runtime[llamaindex]`, `v2.1+`)**: `KestToolWrapper` + `KestWorkflowMixin` storing `Kest-Lineage`/`Kest-Cap` in `ctx.store` and merging parallel `@step` branches deterministically via `Lineage.merge()` (`REQ-CRYPTO-06`).

---

## 5. Part II: Autonomous Coding Agents & IDE Harnesses (Deep Dive)

### 5.1 Google Antigravity (`agy` CLI, IDE, App) — **`[v2.0 MVP Target]`**

- **Exact Interception Seams:**
  1. **Declarative Shell/Script Hooks (`hooks.json`)**:
     - Paths: Workspace `<workspace>/.agents/hooks.json`, Global `~/.gemini/config/hooks.json`, Plugin `<plugin-root>/hooks.json`, and organization-managed policies.
     - Events: `PreToolUse`, `PostToolUse` (grouped `{matcher, hooks[]}`), plus `SessionStart`, `PreInvocation`, `PostInvocation`, `Stop` (flat arrays).
     - Verbatim Matchers: `"run_command"`, **`"write_file|edit_file"`**, `"call_mcp_tool|mcp_.*"`, or **`".*"`** (never invalid `"*"` or retired `write_to_file`/`replace_file_content`).
     - I/O Contract: Strict ProtoJSON camelCase (`conversationId`, `toolCall`, `overwriteResult`, `injectSteps`, `terminationReason`, `fullyIdle`, `continuationActive`). **MUST exit `0` and emit `{"decision": "deny", "reason": "..."}` on `stdout` to block** (user/workspace hook crashes/timeouts **fail open**; org-managed policies fail closed).
  2. **MCP Configuration (`mcp_config.json`)**: `<workspace>/.agents/mcp_config.json` and `~/.gemini/config/mcp_config.json`.
- **High-Leverage Kest v2 Pattern (`[v2.0 MVP]`):**
  - `kest init --harness antigravity --profile balanced` writes `.agents/hooks.json` invoking self-contained **`kest hook antigravity`** on `SessionStart`, `PreInvocation` (`.tip.json` init/clear `closed` + `turn_id` increment), `PreToolUse` / `PostToolUse` (`matcher: ".*"`), and `Stop` (marks `"closed": true`), and wraps `.agents/mcp_config.json` servers via **`kest mcp-proxy`** (`REQ-BOUND-01/02`).
  - `kest hook antigravity` uses **typed Rust ProtoJSON structs** (`#[serde(rename_all = "camelCase")]`) applying **`#[serde(deny_unknown_fields)]` strictly to Antigravity stdout structs** while keeping **stdin** deserialization tolerant of additive upstream fields, catches all internal errors to emit exit `0` + `decision: "deny"`, gates `Stop` verification on `terminationReason === "NO_TOOL_CALL" && fullyIdle && !continuationActive`, and formats `reason` using `opaque_agent_reason` (`REQ-OBS-01`).
  - On `require_hitl`, `kest hook antigravity` denies immediately with a signed HITL challenge (`kest approve <challenge_id>`)—never blocking the hook process (`REQ-BOUND-03`).
- **Adoption Pitfalls:** Non-zero exits fail open in user hooks; unknown top-level ProtoJSON fields break parsing; Stage 0 same-UID hooks are non-adversarial guardrails unless paired with org-managed hooks + OS sandboxing (`REQ-BOUND-02`).

### 5.2 Claude Code — **`[v2.0 MVP Target]`**

- **Exact Interception Seams:**
  1. **CLI & Managed Hooks (`settings.json`)**:
     - Paths: User `~/.claude/settings.json` / `~/.claude.json`, Project `.claude/settings.json`, Enterprise `/etc/claude-code/managed-settings.json` (`allowManagedHooksOnly`, `allowManagedMcpServersOnly`).
     - Events: `PreToolUse`, `PostToolUse`, `UserPromptSubmit`, `PermissionRequest`, `Stop`, `SessionStart`.
     - Matchers: `"Bash"`, `"Edit|Write"`, `"mcp__<server>__.*"`.
     - I/O Contract: JSON on `stdin`; **exit `2`** (reason on `stderr`) deterministically blocks `PreToolUse`, or JSON decision (`allow`/`deny`/`ask`/rewritten `updatedInput`) on `stdout`.
  2. **MCP**: `.mcp.json` / `~/.claude.json`.
- **High-Leverage Kest v2 Pattern (`[v2.0 MVP]`):**
  - `kest init --harness claude-code --profile balanced` configures `SessionStart`, `UserPromptSubmit` (`turn_id` increment), `PreToolUse`, `PostToolUse`, `PostToolUseFailure` (stale FIFO removal), `Stop`, and `SessionEnd` (`"closed": true`) to invoke self-contained **`kest hook claude-code`** and wraps `.mcp.json` servers through **`kest mcp-proxy`**.
  - Enterprise deployments distribute `managed-settings.json` with `allowManagedHooksOnly: true` and `allowManagedMcpServersOnly: true`.
  - Maps `require_hitl` obligations cleanly to Claude Code's native **`"permissionDecision": "ask"` strictly for non-MCP native tools (`Bash`, `Edit`, `Write`)** when `permission_mode` is interactive and profile is not `strict` (recording `hitl_mode: "native_ask"` in `KestEntry.policy_context`), falling back to `deny` + signed `kest approve` challenge on `bypassPermissions`/`dontAsk`/`strict` and always requiring `kest approve` (`application/kest-hitl+jws`) for MCP `require_hitl`—never blocking the hook subprocess (`REQ-BOUND-03`).
- **Adoption Pitfalls:** Do not rely on SDK `can_use_tool` (skipped under `bypassPermissions`); enforce policy in `PreToolUse` (`REQ-BOUND-02`).

### 5.3 Post-MVP Coding Harnesses (`[v2.0.x]` & `[v2.1+]` Target Ecosystem Rollout)

- **OpenAI Codex CLI (`[v2.0.x]`)**: `.codex/hooks.json` / `requirements.toml` (`PreToolUse`, `PreModelRequest`, exit `2` block) + native `bubblewrap`/`seccomp` (`network_access = false`) paired with `kest mcp-proxy`. Enforce via global `requirements.toml` so `--dangerously-bypass-approvals-and-sandbox` or untrusted `.codex/hooks.json` cannot bypass guardrails.
- **Cursor (`[v2.0.x]`)**: `.cursor/hooks.json` (`beforeShellExecution`, `preToolUse`, `postToolUse`, `beforeMCPExecution`) MUST emit **`"failClosed": true`** per hook (`V2-P4`), paired with `kest mcp-proxy` on `.cursor/mcp.json`.
- **Windsurf / Cascade (`[v2.0.x]`)**: `.windsurf/hooks.json` (`pre_run_command`, `pre_read_code`, `pre_write_code`, `pre_mcp_tool_use`, exit `2` block) + global `~/.codeium/windsurf/mcp_config.json` resolved per-project via `(workspace_root, server_id, upstream_origin)` using MCP `roots/list` (`REQ-BOUND-01`).
- **Cline / Roo Code / Kilo (`[v2.0.x]`)**: Extensionless executable `.clinerules/hooks/{PreToolUse,PostToolUse}` returning exit `0` + `{"cancel": true/false}`, plus Roo/Kilo Custom Modes mapped to attenuated `Kest-Cap` profiles (`REQ-TRUST-04`).
- **GitHub Copilot (`[v2.0.x]`)**: Default-branch `.github/hooks/kest.json` invoking static `kest hook copilot` binary inside ephemeral Actions/cloud runners + `kest verify` PR checks (`REQ-OBS-03`).
- **OpenCode (`[v2.0.x]`)**: In-process TS plugin `@kest/opencode-plugin` (`tool.execute.before`/`after`) backed by `kest-kernel` N-API/WASM (`v2.0.x`), emitting `opaque_agent_reason` errors (`REQ-OBS-01`).
- **OpenHands & Aider (`[v2.1+]`)**: No native pre-tool hook engine in Aider (and deferred `.aider.conf.yml` supply-chain risk); isolated in `v2.1` via **`kest exec`** (`bubblewrap`/`srt`/Docker+gVisor, `network_access=false`, host secrets stripped) routing `ToolProxy` → **local `kest mcp-proxy`** (`v2.1`, upgrading to Envoy/`kest-gateway` + `KestSecurityAnalyzer` in `v2.2`) (`REQ-BOUND-05/06`).

---

## 6. Part III: Interoperability Protocols & Observability Standards

### 6.1 Model Context Protocol (MCP — Stdio & Streamable HTTP)

- **2025–2026 Protocol Mechanics:**
  - **Stdio Transport**: Client spawns server as subprocess; JSON-RPC 2.0 over `stdin`/`stdout`, logs on `stderr`; cancellation via `notifications/cancelled`.
  - **Streamable HTTP Transport**: Single HTTP POST endpoint returning `application/json` or request-scoped `text/event-stream` (SSE).
  - **July 2026 Stateless Shift (`_meta` vs `Mcp-Session-Id`)**: Moves per-request metadata into JSON-RPC **`_meta`**, while allowing Streamable HTTP bindings to mirror selected `_meta` keys into HTTP headers.
- **Kest v2 Protocol-Boundary Integration (`kest mcp-proxy` `[v2.0 MVP]` → Envoy `kest-gateway` `[v2.2]`):**
  1. **Dual-Carrier Split Envelope (`REQ-PROTO-01`, `REQ-PROTO-04`)**:
     - Runs as a local stdio proxy (`--upstream-stdio` or `--upstream-http https://...`, zero pre-bound local HTTP ports in MVP).
     - For Kest-aware upstreams: injects `≤ 640 B` `Kest-Lineage` (short keys `(v, tid, rh, th, lr, exp)` + compact JWS `sig`, `th` cardinality 1) in `params._meta["io.kest/lineage"]` and `≤ 4 KB` `Kest-Cap` (`1` root + `≤ 3` immutable caveat links checkpointed via sans-IO `CheckpointRequired` / `PolicyAuthoritySigner` at `3` links or `> 3,500 B`, `lineage_tip_hash`, `delegatee` principal matching, O(1) `act`, delta `added_taints` folded left-to-right into `≤ 16` coalesced `(label, origin_entry_id)` taints) in `params._meta["io.kest/cap"]`, mirroring both into HTTP headers (`Kest-Lineage`, `Kest-Cap`) on `--upstream-http` (with legacy `Mcp-Session-Id` passthrough).
     - **Bidirectional `_meta` Stripping & Handoff (`REQ-PROTO-04`, `REQ-BOUND-01/02`)**: `PreToolUse` prunes stale forward FIFO entries (`now_ms > expires_at_ms` or prior `turn_id` of `session_hash`; `PostToolUseFailure` removes failed items) and pushes `(session_hash, Kest-Lineage, Kest-Cap, ttl_ms, hitl_approval_jws?)` into companion-`.lock`-guarded FIFO storage (keyed by `(workspace_root, server_id, bare_tool_name, raw_args_jcs_sha256)` with `{}` arg normalization and `300,000 ms` forward TTL so Claude Code's built-in MCP `"Allow?"` prompt does not expire `allow`ed entries); `kest mcp-proxy` pops and re-verifies any attached `hitl_approval_jws` (`hitl_approvers` signature + `(session_hash, action, input_hash)`) and discards the FIFO entry, strips `params._meta["io.kest/*"]` before forwarding to **non-Kest** upstreams, and on **inbound responses (`result._meta`)**, extracts and verifies any returned `io.kest/lineage` and `io.kest/cap` (failing closed on invalid signatures), pushes a `session_hash`-keyed companion-`.lock`-guarded return FIFO record (`(session_hash, workspace_root, server_id, bare_tool_name, raw_args_jcs_sha256)`) for `kest hook PostToolUse` (which withholds output via `overwriteResult` or block/stderr if missing/expired), and **strips** `io.kest/*` before returning `result` to the agent/LLM. For `resources/read` and `sampling/createMessage` (backed by `.tip.json` cleared to `"closed": false` on `SessionStart`/`PreInvocation` and marked `"closed": true` on `Stop`/`SessionEnd`), acquires `flock`/`LockFileEx` on companion **`.tip.lock`** around temp-write/`fsync`/`rename` of the active non-closed `.tip.json` (via `last_active_ms` TTL).
  2. **Pinned Credential Injection & Redirect Ban (`REQ-BOUND-01`)**: Resolves secrets from `env://`, `op://`, or OS `keyring` (headless Linux uses `env://`/`op://`) strictly on the outbound hop to registered pinned HTTPS origins (`--upstream-http` uses static `Bearer` in MVP with OAuth 2.1 PKCE in `v2.0.x`/`v2.1+`, and **disables ALL HTTP redirects (`Policy::none()`)**) or pinned `(executable_path, executable_sha256, normalized_argv, entrypoint_or_lockfile_sha256)` `--upstream-stdio` launchers (rejecting `npx -y`/unpinned `uvx` by default) scoped to `(workspace_root, server_id, upstream_origin)` (with `roots/list` fallback).
  3. **Full Method & SSE Frame Governance (`REQ-BOUND-01`, `REQ-BOUND-03`)**: Enforces 4-tier Cedar ABAC on `tools/call`, `resources/read`, and `sampling/createMessage`; applies `untrusted:mcp:<server>` taints; runs best-effort `gitleaks`-style boundary redaction with **full SSE `data:` frame overlap scanning (`≥ 256 B`)** in `v2.0 MVP` (and `HandleVault` sealing in `v2.1+`).

### 6.2 Agent-to-Agent (A2A) Protocol (`[v2.2]` Cluster `kest-gateway`)

- **2025–2026 Protocol Mechanics:** Signed `/.well-known/agent-card.json` (RFC 7515 JWS + RFC 8785 JCS), JSON-RPC/gRPC/HTTP bindings (`message/send`, `tasks/send`, `SendStreamingMessage`), task states (`submitted`, `working`, `input-required`, `completed`), and `Message`/`Task.metadata`.
- **Kest v2.2 Integration (Envoy `ext_authz`/`ext_proc` `kest-gateway` PEP):**
  1. **Agent Card Verification**: Verifies remote Agent Card JWS signatures against role-scoped `TrustBundle` (`REQ-CRYPTO-03`).
  2. **Attenuated Delegation (`REQ-TRUST-04`, `REQ-PROTO-04`)**: Attaches `Kest-Lineage` + `Kest-Cap` in HTTP/gRPC headers and `Message.metadata`/`Task.metadata`, applies `untrusted:a2a:<agent_id>` ingress taints, and merges parallel remote task tips via `Lineage.merge()` (`REQ-CRYPTO-06`, `REQ-TRUST-02`).
  3. **`input-required` ↔ `require_hitl`**: Bridges Kest HITL step-up obligations onto A2A's `input-required` task state (`REQ-BOUND-06`).

### 6.3 OpenTelemetry GenAI Semantic Conventions (`[v2.0 MVP]` `KestSpanProcessor`)

- **Strict Separation of Audit Ledger vs. Sampled OTel Traces (`REQ-PROTO-02`, `REQ-OBS-02`):** Full `KestEntry` DAGs stream to the **unsampled `JSONL` (`O_APPEND`) `LineageStore`**, while `KestSpanProcessor` exports via standard **OTel Collector / OTLP Protobuf** exporters and enriches `invoke_agent`, `execute_tool`, and `a2a.*` spans with `kest.entry_id`, `kest.root_hash`, `kest.tip_hash`, `kest.trust_score`, `kest.decision`, `kest.taint_count`, and `kest.policy_bundle_version`.
- **Mandatory Payload & `gen_ai.tool.*` Scrubbing (`REQ-OBS-04`, `REQ-PROTO-03`):** `KestSpanProcessor` **explicitly scrubs/omits** raw JWTs, W3C `baggage` secrets, **`gen_ai.tool.arguments`**, **`gen_ai.tool.call.result`**, and raw `gen_ai.*.messages` attributes so sensitive prompts/outputs never leak into telemetry backends.

---

## 7. Cross-Cutting Adoption Pitfalls & Architectural Mitigations

| Pitfall | Where It Happens | Root Cause | Kest v2 Concrete Mitigation |
|---|---|---|---|
| **1. Subprocess Hook Latency & Daemon SPOF** | Antigravity, Claude Code (+ post-MVP harnesses) | Spawning Python per tool call adds 150–400 ms; requiring a daemon creates an availability SPOF. | **100% daemonless** self-contained Rust **`kest hook`** (`kest-kernel` + Cedar, **p99 ≤ 5 ms** cold, **< 1 ms** O(1) file-locked `.kest/state/<session_hash>.tip.json`; optional `kestd` deferred to `v2.1+`, `NFR-02`, `REQ-BOUND-02`). |
| **2. Fail-Open & Exit-Code Mismatch** | Antigravity (exit `0` + ProtoJSON deny; crashes fail open) vs Claude Code (exit `2`) vs Cursor (`failClosed: true`) | Incompatible harness hook contracts & silent fail-open defaults. | Strict stdout / tolerant stdin Rust ProtoJSON structs + per-harness adapters + fail-closed `try/catch` (`REQ-BOUND-02`); org-managed hooks + Stage 2 OS sandboxing for adversarial containment. |
| **3. Streaming Split Secrets & SSE Buffering** | MCP `--upstream-http` SSE, A2A streaming, Vercel AI `streamText` | Naive per-chunk regex misses secrets split across TCP/SSE frames; full buffering breaks streaming UX. | Enforce Cedar ABAC **pre-call**; reassemble SSE `data:` frames with a **`≥ 256 B` overlap window** (`REQ-BOUND-03`) in `v2.0 MVP` and seal via `HandleVault` in `v2.1+`. |
| **4. Wire Header Overflow, Digest Inversion & Taint Split-Brain** | Multi-hop MCP/HTTP fan-in, stateless receivers & hook/proxy gap | Unmerged `tip_hashes` or repeated tool taints grow past 4 KB; one-way digests break stateless verification; `mcp-proxy` vs `kest hook` drift. | Enforce cardinality-1 `th` `tip_hash` in **`≤ 640 B` `Kest-Lineage`** (short keys `v, tid, rh, th, lr, exp`, unpadded base64url) + **`≤ 4 KB` `Kest-Cap`** (`1` root + `≤ 3` immutable caveat links checkpointed via sans-IO `PolicyAuthoritySigner` at `3` links or `> 3,500 B`, `lineage_tip_hash`, `delegatee` principal matching, O(1) `act`, delta `added_taints` folded left-to-right into `≤ 16` coalesced taints) + companion-`.lock`-guarded forward (`hitl_approval_jws?`)/`session_hash`-keyed return FIFO handoffs + `.tip.lock`-guarded atomic `.tip.json` (`SessionStart`/`PreInvocation` init, `Stop`/`SessionEnd` `closed: true`) for non-tool MCP (`REQ-PROTO-01`, `REQ-BOUND-01/02`). |
| **5. Async `contextvars` & Diamond Merge Races** | LangGraph `Send()` threadpools, AG2 actors, LlamaIndex `@step`s | Threadpools drop `contextvars`; naive diamond merges drop taints sanitized on only one branch. | `contextvars.copy_context()` (`REQ-PROTO-05`), explicit `Lineage.merge()` per-label coalescing (`origin_entry_id = merge_entry_id`, `REQ-TRUST-02`, `REQ-CRYPTO-06`), and idempotent `min` trust (`REQ-TRUST-01`). |
| **6. Local Port Hijacking, Unpinned Launchers & Redirects** | Local HTTP MCP proxies & global `mcp_config.json` | Pre-bound localhost ports risk same-UID hijacking/OAuth clashes; `npx -y`/HTTP redirects leak creds. | MVP uses **stdio-only / stdio-bridged `--upstream-http`** (static `Bearer` + `Policy::none()` redirect ban), forbids `GetSecret` IPC, pins `(executable_path, executable_sha256, normalized_argv, entrypoint_or_lockfile_sha256)` (rejecting `npx -y`/unpinned `uvx`), and uses `env://`/`op://` on headless Linux (`REQ-BOUND-01`). |
| **7. Developer Ergonomic Friction** | Manual Cedar authoring & blocking sync hooks | Teams disable security tools if onboarding takes >5 min or `require_hitl` hangs CLI hooks. | `kest init --profile strict\|balanced\|audit` compiles **self-protecting YAML/JSON starter packs** to Cedar (`REQ-POLICY-01`), `env://`/`op://`/OS `keyring` removes `.mcp.json` tokens, and sync hooks return signed HITL challenges (`hitl_approvers` + interactive TTY/keyring `kest approve`, required for MCP `require_hitl` and `bypassPermissions`/`dontAsk`/`strict`) or native `ask` strictly for interactive non-MCP native tools (`hitl_mode: "native_ask"`, `REQ-BOUND-03`). |

---

## 8. Prioritized Implementation Roadmap (Synced with `KEST-V2-REQUIREMENTS.md`)

1. **Phase 0 & Phase 1 — Kernel, Spec, Golden Vectors & Cedar Engine (`v2.0` Foundation):**
   - Clean workspace, Golden Vector Suite (`Rust + PyO3`), `kest-kernel` (JCS, JWS+`typ` incl. `application/kest-hitl+jws`, short keys `v, tid, rh, th, lr, exp` + unpadded base64url wire encodings, WAL intent + single outcome-bound `KestEntry` with SHA-256 `parent_ids`, idempotent `min` lattice, per-label coalescing `(label, origin_entry_id)` algebra, `≤ 640 B` `Kest-Lineage` + `≤ 4 KB` `Kest-Cap` with `1` root + `≤ 3` immutable caveat links checkpointed via sans-IO `CheckpointRequired` / `PolicyAuthoritySigner` at `3` links or `> 3,500 B`, delta `added_taints` folded left-to-right, `lineage_tip_hash`, `delegatee` principal matching, O(1) `act`, role-scoped `TrustBundle`), embedded `cedar-policy`, companion-`.lock`-guarded atomic `.kest/state/<session_hash>.tip.json` (`last_active_ms` TTL + `closed` flag), `JSONL` (`O_APPEND`) `LineageStore`, and offline **100% daemonless** `kest verify` (fail-closed on `aborted_unsealed` by default, `--allow-aborted-unsealed` for forensics) / `inspect` / `explain` / `approve`.
2. **Phase 2 — `v2.0 MVP Wedge GA` (Maximum Leverage, Zero Code Change, 100% Daemonless):**
   - **`kest mcp-proxy`** (Stdio + stdio-bridged `--upstream-http` static `Bearer` + `Policy::none()` redirect ban, bidirectional `_meta` verification/stripping + companion-`.lock`-guarded forward `(session_hash, Kest-Lineage, Kest-Cap, ttl_ms, hitl_approval_jws?)` / `session_hash`-keyed return FIFO handoffs with `{}` normalization, `300,000 ms` forward TTL, and `hitl_approval_jws` re-verification on pop + `.tip.lock`-guarded atomic non-closed `.tip.json` updates for `resources/read`/`sampling/createMessage`, `env://`/`op://`/OS `keyring` with headless `env://`/`op://` and full stdio launcher pinning rejecting `npx -y`/unpinned `uvx`, `tools/call` + `resources/read` + `sampling/createMessage`, SSE overlap `gitleaks` redaction, non-blocking HITL challenge).
   - **100% daemonless `kest hook` + `kest init`** (`strict`/`balanced`/`audit` self-protecting YAML/JSON-to-Cedar packs) for **Google Antigravity** (strict stdout / tolerant stdin ProtoJSON) and **Claude Code** (native `ask` strictly for interactive/non-`strict` non-MCP native tools with `hitl_mode: "native_ask"` receipt tag; `kest approve` on `bypassPermissions`/`dontAsk`/`strict` and all MCP `require_hitl`), with `SessionStart`/`PreInvocation` `.tip.json` initialization (`"closed": false`), `Stop`/`SessionEnd` `"closed": true`, `turn_id` + `PostToolUseFailure` stale forward FIFO pruning, and companion-`.lock` HITL state.
   - **`kest-runtime` (`FastAPI`/`HTTPX`) + `kest-runtime[langgraph]`** (`Send()` `copy_context()`, `Lineage.merge()` reducer, async `interrupt()` HITL, `KestSpanProcessor` scrubbing `gen_ai.tool.*`, `opaque_agent_reason` vs `developer_verbose`).
3. **Phase 2.x (`v2.0.x`) — Polyglot N-API/WASM, Remaining Coding Harnesses & Tier-2 Adapters:**
   - `kest-kernel` N-API/WASM bindings (`@kest/vercel-ai`, `@kest/opencode-plugin`), OAuth 2.1 PKCE passthrough for `--upstream-http`, remaining coding harnesses (**Codex CLI, Cursor, Windsurf, Cline/Kilo, Copilot, OpenCode**), Tier-2 adapters (**Google ADK, OpenAI Agents SDK, PydanticAI, AWS Strands, Claude Agent SDK, Antigravity SDK**), and `v0.3.0` `Passport` read shim.
4. **Phase 3 (`v2.1`) — `kest-vault`, OS-Sandbox `kest-sandbox`, Optional `kestd` & Rego Parity:**
   - **`kest-vault`** (`HandleVault` `AES-256-GCM` + `safe_view` + `TemplateEngine` + `SQLite`/`Postgres`/`S3 WORM`), **`kest-sandbox`** (`bubblewrap`/`srt`/`enableTerminalSandbox`/Docker+gVisor, `kest exec` for **Aider** & **OpenHands**, `ToolProxy` → **local `kest mcp-proxy`**), optional `kestd` warm cache daemon, **OPA/Rego** IR parity, and OpenSSF Scorecard `≥ 8.5/10` + SLSA provenance.
5. **Phase 4 (`v2.2`) — Cluster `kest-gateway` (Envoy), A2A Mesh, Tier-3 Adapters & Compliance:**
   - Cluster **`kest-gateway`** (built on **Envoy `ext_authz`/`ext_proc`** + A2A PEP), SPIFFE/SPIRE & AWS STS `IdentityProvider`s, remote PDPs, Tier-3 adapters (**CrewAI, AG2, LlamaIndex, OpenHands `KestSecurityAnalyzer`**), Compliance exports, and Rekor/RFC 3161 Transparency Log anchoring.
