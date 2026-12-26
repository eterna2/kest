# Kest v2.2 Demo Video Generator

Reproducible scripts, narration prompts, and storyboard for generating the two landscape (`1280×720` `16:9`, mobile-friendly) narrated Kest v2.2 videos:

- **Part 1 — Guide** (`kest_v2_part1_guide.mp4`, `~4m30s`): workbench overview, 4-layer fail-closed Policies & 12 inbuilt invariants, Full Manifest Reference Guide (`01`–`06` + `zone_mode`), raw `manifest.json` / `policy.cedar`, agent charters, `coi:regions`, `research_summary_v1`, and all 5 tools with field-level JSON highlights.
- **Part 2 — Interactive 18-Turn Demo (v2.3 incl. MCP)** (`kest_v2_3_part2_demo.mp4`, `~10m24s`): 4-beat cadence across all 18 single-session turns (`Scenario Slate → Typed English / Real Popovers → Response → Diff-Only Ledger / MCP Logs + State Peeks`), introducing `stateless_verifier` (`mcp-ro`), `durable` (`mcp-durable`), `MCP Logs`, `MERKLE VERIFIED` audit, expanded signed JWS claims, and the 7-step Deep Agents + MCP Guide outro.

Generated artifacts (`.mp4`, `.srt`, `.mp3`, `.webm`, `.png`) are written to `out/` and excluded by [`.gitignore`](.gitignore).

## Layout

| Path | Purpose |
| :--- | :--- |
| [`prompts/part1-guide.json`](prompts/part1-guide.json) | Voice-over text, voice settings, chapter titles, and scene order for Part 1 (`s01_intro`–`s10_tool_grant_iam`). |
| [`prompts/part2-demo.json`](prompts/part2-demo.json) | Paired `expect_vo` / `explain_vo` prompts, Scenario Slate metadata, display-vs-backend prompt mappings, and outro for Part 2 (`d00`–`d17`). |
| [`storyboard.md`](storyboard.md) | Editorial storyboard, chapter timestamps, and YouTube upload checklist (`@kest`). |
| [`build_part1_guide.py`](build_part1_guide.py) | Records Part 1 with `popover="manual"` top-layer VFX spotlights aligned to narration pauses and muxes H.264 + AAC (`-16 LUFS`) + short mobile captions. |
| [`build_part2_demo.py`](build_part2_demo.py) | Synthesizes paired `expect`/`explain` narration clips, rewrites clean typed English prompts on `POST /api/conversations/*/chat` for `kest-mock-v1`, enforces fail-fast turn assertions, records Part 2 v2, and muxes MP4 + SRT. |

## Prerequisites

1. **Running workbench server** (Docker PostgreSQL 17 + `open-websearch` MCP + built Astro UI) on `http://127.0.0.1:8787`:
   ```powershell
   proto run moon -- run postgres-workbench:serve
   ```
2. **`ffmpeg` and `ffprobe`** on `PATH` (for muxing H.264 High@L4.1, `-16 LUFS` loudness normalization, and verification frames).
3. **Playwright Chromium** installed once via `uv`:
   ```powershell
   proto run uv -- run --with playwright playwright install chromium
   ```
   *(Pass `--chrome <path>` to target a specific local Chromium binary.)*
4. **Network access to Microsoft `edge-tts`** (first run caches all MP3 segments under `out/cache/` so subsequent visual/VFX edits skip TTS).

## Regenerating the Videos

Run from the repository root:

```powershell
# Part 1 — Guide (1280x720 16:9, mobile-friendly)
proto run uv -- run --with playwright --with edge-tts python -u examples/end-to-end/postgres-workbench/video/build_part1_guide.py

# Part 2 — Interactive Multi-Turn Demo v2 (1280x720 16:9, mobile-friendly)
proto run uv -- run --with playwright --with edge-tts python -u examples/end-to-end/postgres-workbench/video/build_part2_demo.py
```

Common flags supported by both scripts:

- `--url http://127.0.0.1:8787` — workbench server URL
- `--out-dir <path>` — output directory for `.mp4`, `.srt`, TTS cache, and verification frames (defaults to `examples/end-to-end/postgres-workbench/video/out/`)
- `--chrome <path>` — optional explicit Chromium / `chrome-headless-shell` executable path
- `--skip-checks` — skip extracting verification PNG frames

## Updating Narration or Prompts

1. Edit [`prompts/part1-guide.json`](prompts/part1-guide.json) or [`prompts/part2-demo.json`](prompts/part2-demo.json).
2. Delete only the modified clip's cached MP3 under `out/cache/` (or pass `--refresh-tts`) so unchanged clips stay cached.
3. Re-run the matching builder script and inspect the extracted PNG frames under `out/checks/` plus `ffprobe` streams.
4. Upload the regenerated MP4s to YouTube under **`@kest`** (with the generated `.srt` uploaded as English CC) and paste the two YouTube video IDs into the `youtubeId` prop in:
   - `website/src/content/blog/kest-v2-guide-part-1-manifest-policies-and-tools.mdx`
   - `website/src/content/blog/kest-v2-guide-part-2-live-16-turn-demo.mdx`

## Technical Details

- **Video encoding:** `libx264` High@L4.1, `yuv420p`, `30 fps`, `-crf 19`, `-g 60` (2s keyframes for mobile seeking), `-movflags +faststart`.
- **Audio encoding:** AAC-LC `44.1 kHz` mono `160 kbps`, normalized with `loudnorm=I=-16:TP=-1.5:LRA=11`.
- **Captions:** English `mov_text` embedded track + standalone `.srt`, automatically split into `<= 64`-character cues for landscape phone readability.
- **VFX overlay:** Injected strictly inside the Playwright session using an HTML Top Layer `popover="manual"` element so spotlight cutouts, pulsing focus rings, Scenario Slate cards, and callout pills render cleanly above native `<dialog>.showModal()` modals with zero changes to the workbench source code.
- **Mock LLM routing in Part 2:** `page.route("**/api/conversations/*/chat", ...)` keeps the typed English prompt visible in `#prompt-input` and chat bubbles while forwarding the matching `[STEP:...]` / `[SCENARIO:...]` / `[PROMPT:...]` marker to `kest-mock-v1`. Every Kest policy check, Ed25519 signature, live DuckDuckGo MCP query, and PostgreSQL commit still runs for real.
