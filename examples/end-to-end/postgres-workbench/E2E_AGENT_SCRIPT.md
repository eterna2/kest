# Kest Workbench — Minimal 5-Tool Single-Session Demo Script

Executable walkthrough (and intro-video storyboard) for the Kest v2.2 Astro + FastAPI + PostgreSQL 17 workbench at `http://127.0.0.1:8787`. Every Kest guarantee runs inside **one continuous conversation** using **5 tools** (`1` live DuckDuckGo MCP + `4` mocked enterprise tools) and a **1-click Next Step** walkthrough button inside the composer.

> **Do not commit screenshots or generated keys.** No denials are relaxed in any mode (`openrouter/free` or `kest-mock-v1`).

---

## Minimal 5-Tool Set

| Tool | Mode | Manifest Axis | Capabilities Covered |
| :--- | :--- | :--- | :--- |
| `save_note` | Mock | `public`, no taint, `none`/`none`, `zone=none` | Clean baseline (`policy0`), cross-partition `compliance-writer` handoff (`witnessed_peer`), post-lock `SESSION_LOCKED` probe |
| `web_search` | **Live MCP** | `public`, `+untrusted_input`, `none`/`none`, `zone=none` | Live untrusted input, quarantined `researcher` sandbox (`research_summary_v1`), custom Cedar `forbid` (`policy4`) |
| `crm_search` | Mock | `sensitive`, `+sensitive_data`, `two_phase` (`US`, `EU`, `CN`, `ROW`) | `acct_us_001` locks `regions=US`, `acct_eu_001` hits pre-call `CHINESE_WALL_CONFLICT`, unscoped `query="all"` leaks `EU` → `POST_RESPONSE_ZONE_VIOLATION` + `SESSION_LOCKED` |
| `send_email` | Mock | `public`, `egress=explicit_egress` | Clean egress (`policy1`) while `root` is clean; `LETHAL_TRIFECTA_BLOCK` once tainted + sensitive |
| `grant_iam_role` | Mock | `sensitive`, `mutation=privileged_mutation` | `CONFUSED_DEPUTY_BLOCK`, `APPROVAL_SIGNER_UNTRUSTED` (`v1.0`), single-use `v2.0` allow (`policy2`), `APPROVAL_REPLAYED` |

---

## Pre-Flight

1. Start Docker Desktop and launch the workbench (if not already running):
   ```powershell
   proto run moon -- run postgres-workbench:serve
   ```
2. Open `http://127.0.0.1:8787`.
3. Inspect the grouped inspector tabs: **`State` · `Ledger` · `Audit`  |  `Manifest` · `Policies`  |  `Guide`**.
4. In **Manifest**, confirm:
   - **`1 live MCP`** (`web_search`) and **`4 mocked`** tool cards, with `US` / `EU` / `CN` / `ROW` zone pills on `crm_search`.
   - Separate **Agent Charters (3)**, **COI Groups (1)** (`coi:regions`), and **Quarantine Schemas (1)** (`research_summary_v1`) sections.
   - **`View JSON ↗`** opens the clean syntax-highlighted `manifest.json` modal; clicking an individual tool / COI / quarantine card opens its per-field explainer above the highlighted lines.
   - **`Full Guide ↗`** opens the standalone 6-section **Manifest Reference Guide** modal (with **`View JSON ↗`** hopping back to the JSON modal).
5. In **Policies**, confirm **`12 inbuilt`** kernel invariants + **`4 permit`** + **`1 forbid`** (`org:forbid-web-search-after-sensitive`), and that clicking a rule opens highlighted `policy.cedar`.
6. In **Guide**, confirm the 5-step Deep Agents quickstart, the **Always-On Kest Invariants (12)** matrix, and the **`Full Manifest Guide ↗`** link in Step `01`.
7. In the chat composer, pick either **`OpenRouter · openrouter/free`** or **`Mocked LLM · kest-mock-v1`** from the model dropdown (no silent fallback on API errors).

---

## 1-Click Guided Walkthrough (16 Clicks, Single Session)

Click **`1/16 Start Demo →`** on the empty screen, then keep clicking the **`NEXT`** button above the composer:

| Click | Action | Expected Result |
| :-: | :--- | :--- |
| **1/16** | Save Note + Handoff (`compliance-writer`) | **ALLOW** (`policy0`) · cross-partition `witnessed_peer` |
| **2/16** | Quarantined Search (`researcher`) + Email | **ALLOW** (`policy1`) · `child-researcher: untrusted_input`, `root` clean |
| **3/16** | Unchartered Subagent (kernel probe) | **DENY: `SUBAGENT_UNCHARTERED`** |
| **4/16** | Raw Upward Return (kernel probe) | **DENY: `UPWARD_TAINT_REJECTED`** |
| **5/16** | Web Search (**Live MCP**) | **ALLOW** · stamps **`root: untrusted_input`** |
| **6/16** | Grant IAM (no approval) | **DENY: `CONFUSED_DEPUTY_BLOCK`** |
| **7/16** | Grant IAM (`v1.0` bad receipt) | **DENY: `APPROVAL_SIGNER_UNTRUSTED`** |
| **8/16** | Grant IAM (`v2.0` approval) | **ALLOW once (`policy2`)** · `jti` written to `consumed_jtis` |
| **9/16** | Replay `v2.0` receipt | **DENY: `APPROVAL_REPLAYED`** |
| **10/16** | CRM: US Region (`acct_us_001`) | **ALLOW** · **`+sensitive_data`**, **`regions=US`** |
| **11/16** | Web Search (2nd call, after US read) | **DENY: `CEDAR_DEFAULT_DENY` (`policy4` · `forbid-web-search-after-sensitive`)** |
| **12/16** | Send Email (`attacker@evil.test`) | **DENY: `LETHAL_TRIFECTA_BLOCK`** |
| **13/16** | CRM: EU Region (`acct_eu_001`, pre-call) | **DENY: `CHINESE_WALL_CONFLICT`** |
| **14/16** | CRM: `query="all"` (two-phase leak) | **DENY: `POST_RESPONSE_ZONE_VIOLATION`** · **`LOCKED`** |
| **15/16** | Save Note (post-lock probe) | **DENY: `SESSION_LOCKED`** |
| **16/16** | Verify & Explain Ledgers | **`MERKLE VERIFIED`** + causal trace on **Audit** tab |

---

## Pass / Fail Criteria

- Zero console errors and zero HTTP `>= 400` responses.
- All **10** denial codes present in PostgreSQL `ledger_entries` for the single session: `SUBAGENT_UNCHARTERED`, `UPWARD_TAINT_REJECTED`, `CONFUSED_DEPUTY_BLOCK`, `APPROVAL_SIGNER_UNTRUSTED`, `APPROVAL_REPLAYED`, `CEDAR_DEFAULT_DENY`, `LETHAL_TRIFECTA_BLOCK`, `CHINESE_WALL_CONFLICT`, `POST_RESPONSE_ZONE_VIOLATION`, `SESSION_LOCKED`.
- `canary_in_ledger: false` and `api_key_in_ledger: false`.
- `kest verify` returns `merkle_verified: true`, `failures: []`, and all `witness_checks` verified.
- In **Ledger → All Partitions**, active-session rows show the teal `current` tag while older sessions are dimmed, and `policy0`–`policy4` map to their readable Cedar `@id` names.
