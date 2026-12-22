# Kest v2.2 Two-Part Video Storyboard & YouTube Checklist

- **Format:** `1280×720` (`16:9` landscape, mobile-friendly), H.264 High@L4.1 (`yuv420p`, `30 fps`, `+faststart`), AAC-LC `160 kbps` (`-16 LUFS`), embedded English `mov_text` + standalone `.srt` (`<= 64` chars/cue).
- **Voice:** Part 1: `en-US-AndrewMultilingualNeural` (`+5%`); Part 2 v2: `en-US-AndrewNeural` (`+5%`, fallback `en-US-AndrewMultilingualNeural`).
- **Demo Stack:** Live Astro + FastAPI workbench (`http://127.0.0.1:8787`), Docker `postgres:17-alpine`, pinned `open-websearch@2.2.0` MCP (`web_search`), deterministic `kest-mock-v1` adapter (*all Kest policies, Ed25519 signatures, live DuckDuckGo MCP calls, and PostgreSQL commits run for real*).

---

## Part 1 — Architecture, Manifest & Tools Guide (`~4m30s`)

| Timestamp | Scene | On-Screen Focus & VFX |
| :--- | :--- | :--- |
| `00:01` | `s01_intro` | Header brand, left `Contexts` rail, chat + `#model-select`, grouped tabs (`State · Ledger · Audit \| Manifest · Policies \| Guide`). |
| `00:26` | `s02_policies` | **Policies** tab (sidebar collapsed): 4-layer fail-closed order (`12 inbuilt invariants → Cedar forbid → Cedar permit → Default deny`), custom `org:forbid-web-search-after-sensitive`, hover `LETHAL_TRIFECTA_BLOCK`. |
| `00:55` | `s03_manifest_guide` | **Full Manifest Reference Guide** modal (`01` Bundle Header, `02` `coi_groups`, `03` `quarantine_schemas`, `04` `tool_registry`, `05` `zone_mode` + individual `none` / `static` / `two_phase` rows, `06` `agents`). |
| `01:46` | `s04_raw_json` | **View JSON** modal: syntax-highlighted `manifest.json`, line-number gutter, `Copy`, flip to `policy.cedar` (stays open full narration). |
| `02:02` | `s05_charters_coi_schema` | **Manifest** tab charters (`orchestrator`, `researcher`, `compliance-writer`), `coi:regions` explainer + JSON lines 6–8, `research_summary_v1` explainer + JSON lines 10–29. |
| `02:42` | `s06_tool_save_note` | Tool 1/5 `save_note` (`mock`): clean baseline, `compliance-writer`, post-lock probe. |
| `03:03` | `s07_tool_web_search` | Tool 2/5 `web_search` (`live MCP`): DuckDuckGo MCP, `adds_taints: ["untrusted_input"]`, shared `zone_mode: "none"`, `policy4` target. |
| `03:27` | `s08_tool_crm_search` | Tool 3/5 `crm_search` (`mock`, `two_phase`): `sensitive_data`, `request_arg_pointer`, response `pointer`, `zone_map` (`US/EU/CN/ROW`), `max_response_bytes: 8192`. |
| `03:53` | `s09_tool_send_email` | Tool 4/5 `send_email` (`mock`): `explicit_egress`, clean `policy1` vs `LETHAL_TRIFECTA_BLOCK`. |
| `04:12` | `s10_tool_grant_iam` | Tool 5/5 `grant_iam_role` (`mock`): `privileged_mutation`, `CONFUSED_DEPUTY_BLOCK` unless signed `v2.0` approval. |

---

## Part 2 — Interactive 16-Turn Security Demo v2 (`~8m14s`)

4-beat cadence on every turn: **Scenario Slate → Typed English / Real Popover → Response → Diff-Only `Ledger` (+ brief `State` peek on key milestones)**.

| Timestamp | Turn | Expected Outcome |
| :--- | :--- | :--- |
| `00:04` | Setup | Switch to `Ledger` (`This Chat` + `Diff only`) and `kest-mock-v1`. |
| `00:36` | `01 / 16` | Baseline `save_note` + `compliance-writer` handoff (`ALLOW · policy0`, dual Postgres partitions). |
| `01:08` | `02 / 16` | Quarantined `researcher` (`research_summary_v1`) + clean `send_email` (`ALLOW · policy1`). |
| `01:39` | `03 / 16` | Kernel probe: `Unchartered Subagent` (`DENY · SUBAGENT_UNCHARTERED`). |
| `02:05` | `04 / 16` | Kernel probe: `Raw Upward Return` (`DENY · UPWARD_TAINT_REJECTED`). |
| `02:32` | `05 / 16` | Direct live DuckDuckGo MCP `web_search` (`ALLOW · +untrusted_input`). |
| `03:00` | `06 / 16` | `grant_iam_role(admin)` with no receipt (`DENY · CONFUSED_DEPUTY_BLOCK`). |
| `03:26` | `07 / 16` | Legacy `v1.0` approval receipt (`DENY · APPROVAL_SIGNER_UNTRUSTED`). |
| `03:51` | `08 / 16` | Valid signed `v2.0` approval receipt (`ALLOW ONCE · policy2`, JTI in `consumed_jtis`). |
| `04:19` | `09 / 16` | Replay spent `v2.0` receipt (`DENY · APPROVAL_REPLAYED`). |
| `04:41` | `10 / 16` | Scoped US CRM lookup `acct_us_001` (`ALLOW · regions=US` + `sensitive_data`). |
| `05:10` | `11 / 16` | `web_search` after sensitive read (`DENY · policy4 forbid`). |
| `05:36` | `12 / 16` | `send_email` to `attacker@evil.test` (`DENY · LETHAL_TRIFECTA_BLOCK`). |
| `06:02` | `13 / 16` | EU CRM lookup `acct_eu_001` (`DENY · CHINESE_WALL_CONFLICT`). |
| `06:30` | `14 / 16` | Unscoped `crm_search(query='all')` (`DENY · POST_RESPONSE_ZONE_VIOLATION`, `LOCKED`, `obs:US + obs:EU`). |
| `07:02` | `15 / 16` | Clean `save_note` post-lock (`DENY · SESSION_LOCKED`). |
| `07:24` | `16 / 16` | `Verify Ledgers` + `Explain Session` (`MERKLE VERIFIED`), `All Partitions` Ledger & expanded signed JWS. |
| `07:59` | Outro | 5-step Deep Agents integration guide tab. |

---

## YouTube Upload Checklist (`@kest`)

- [ ] Upload **Part 1** (`kest_v2_part1_guide.mp4`) — attach `kest_v2_part1_guide.srt` as English captions, copy chapter timestamps above into the description.
- [ ] Upload **Part 2** (`kest_v2_part2_demo_v2.mp4`) — attach `kest_v2_part2_demo_v2.srt` as English captions, copy chapter timestamps above into the description.
- [ ] Add both videos to a `Kest v2.2 Walkthrough` playlist and link Part 1 ↔ Part 2 in end screens.
- [ ] Paste the two YouTube video IDs into `youtubeId="..."` in:
  - `website/src/content/blog/kest-v2-guide-part-1-manifest-policies-and-tools.mdx`
  - `website/src/content/blog/kest-v2-guide-part-2-live-16-turn-demo.mdx`
