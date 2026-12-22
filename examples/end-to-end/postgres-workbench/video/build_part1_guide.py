from __future__ import annotations

import argparse
import asyncio
import json
import shutil
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import edge_tts
from playwright.sync_api import Page, sync_playwright

HERE = Path(__file__).resolve().parent
DEFAULT_PROMPTS = HERE / "prompts" / "part1-guide.json"
DEFAULT_OUT_DIR = HERE / "out"
DEFAULT_URL = "http://127.0.0.1:8787"


@dataclass(frozen=True)
class Scene:
    id: str
    chapter: str
    narration: str


def load_prompt_config(path: Path) -> tuple[str, str, str, list[Scene]]:
    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    voice = str(raw.get("voice", "en-US-AndrewMultilingualNeural"))
    fallback = str(raw.get("fallback_voice", "en-US-AndrewNeural"))
    rate = str(raw.get("rate", "+5%"))
    scenes = [
        Scene(id=str(item["id"]), chapter=str(item["chapter"]), narration=str(item["narration"]))
        for item in raw["scenes"]
    ]
    return voice, fallback, rate, scenes


VFX_BOOTSTRAP_JS = r"""
() => {
  if (window.__kestVfx) return;

  const style = document.createElement('style');
  style.textContent = `
    #manifest-guide-modal { width: 95vw !important; max-width: 1220px !important; max-height: 92vh !important; }
    #source-modal { width: 95vw !important; max-width: 1220px !important; max-height: 92vh !important; }
    #manifest-guide-body { padding: 18px 24px 44vh !important; gap: 22px !important; }
    #manifest-guide-body .gm-lead { font-size: 15px !important; line-height: 1.5 !important; }
    #manifest-guide-body .gm-sec-title { font-size: 17.5px !important; }
    #manifest-guide-body .gm-sec-intro { font-size: 14px !important; line-height: 1.48 !important; }
    #manifest-guide-body .source-guide-table { font-size: 13.5px !important; }
    #manifest-guide-body .source-guide-table th,
    #manifest-guide-body .source-guide-table td { padding: 8px 11px !important; line-height: 1.42 !important; }
    #source-modal-explainer { font-size: 13.5px !important; line-height: 1.44 !important; padding: 10px 16px !important; max-height: 31vh !important; }
    #source-modal-body { padding-bottom: 22vh !important; }
    #source-modal .code-viewer { font-size: 14px !important; line-height: 1.52 !important; }
    #tab-manifest { padding-bottom: 44vh !important; }
    #tab-policies { padding-bottom: 38vh !important; }

    .workspace:not(.sidebar-collapsed) .sidebar { width: 204px !important; }
    .tab-btn { font-size: 12px !important; padding: 0 7.5px !important; }
    .tab-divider { margin: 0 4px !important; }
    .section-title { font-size: 12px !important; }
    .spec-card-title { font-size: 14.5px !important; }
    .spec-card-desc { font-size: 13px !important; line-height: 1.42 !important; }
    #chat-log .msg-prose { font-size: 14px !important; line-height: 1.48 !important; }
    .composer-card textarea { font-size: 14px !important; }

    #kest-vfx-root {
      position: fixed; inset: 0; width: 100vw; height: 100vh;
      margin: 0; padding: 0; border: 0; background: transparent;
      pointer-events: none; overflow: hidden; z-index: 2147483647;
      font-family: 'DM Sans', system-ui, -apple-system, sans-serif;
    }
    #kest-vfx-root::backdrop { background: transparent; pointer-events: none; }

    .kvfx-scrim {
      position: fixed; background: rgba(20, 16, 13, 0.44); opacity: 0;
      transition: top 300ms cubic-bezier(0.22,1,0.36,1), left 300ms cubic-bezier(0.22,1,0.36,1),
        width 300ms cubic-bezier(0.22,1,0.36,1), height 300ms cubic-bezier(0.22,1,0.36,1), opacity 220ms ease;
    }
    .kvfx-active .kvfx-scrim { opacity: 1; }

    @keyframes kvfxPulse {
      0%, 100% { box-shadow: 0 0 0 4px rgba(194,81,40,0.28), 0 0 26px rgba(255,244,232,0.32); }
      50% { box-shadow: 0 0 0 7px rgba(194,81,40,0.16), 0 0 36px rgba(255,244,232,0.46); }
    }
    .kvfx-ring {
      position: fixed; border: 3.5px solid #c25128; border-radius: 11px; opacity: 0;
      transition: top 300ms cubic-bezier(0.22,1,0.36,1), left 300ms cubic-bezier(0.22,1,0.36,1),
        width 300ms cubic-bezier(0.22,1,0.36,1), height 300ms cubic-bezier(0.22,1,0.36,1), opacity 220ms ease, border-color 220ms ease;
      animation: kvfxPulse 2.1s ease-in-out infinite;
    }
    .kvfx-active .kvfx-ring { opacity: 1; }
    .kvfx-ring.is-teal { border-color: #0f766e; }

    .kvfx-badge {
      position: fixed; display: inline-flex; align-items: center; gap: 9px; max-width: 680px;
      padding: 8px 14px; border-radius: 999px; background: rgba(20,17,14,0.95);
      border: 1.5px solid rgba(255,255,255,0.2); color: #fdf9f4;
      font-size: 14.5px; font-weight: 600; box-shadow: 0 10px 26px rgba(12,9,7,0.42);
      opacity: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
      transition: top 300ms cubic-bezier(0.22,1,0.36,1), left 300ms cubic-bezier(0.22,1,0.36,1), opacity 220ms ease;
    }
    .kvfx-active .kvfx-badge { opacity: 1; }
    .kvfx-dot { width: 8px; height: 8px; border-radius: 50%; background: #e06c43; flex: 0 0 auto; }
    .kvfx-badge.is-teal .kvfx-dot { background: #2dd4bf; }
    .kvfx-tag { font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 12.5px; font-weight: 700; color: #f6c4ae; }
    .kvfx-badge.is-teal .kvfx-tag { color: #99f6e4; }

    .kvfx-chapter {
      position: fixed; left: 14px; bottom: 12px; display: inline-flex; align-items: center; gap: 10px;
      padding: 7px 14px; border-radius: 9px; background: rgba(20,17,14,0.90);
      border: 1px solid rgba(255,255,255,0.16); color: #fdf9f4; font-size: 13.5px; font-weight: 500;
      box-shadow: 0 8px 20px rgba(0,0,0,0.28); opacity: 0; transition: opacity 260ms ease;
    }
    .kvfx-chapter.is-visible { opacity: 1; }
    .kvfx-chapter-part {
      font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 11.5px; font-weight: 700;
      text-transform: uppercase; letter-spacing: 0.06em; color: #f3a683;
      padding-right: 9px; border-right: 1px solid rgba(255,255,255,0.2);
    }

    .code-line.kvfx-code-focus { background: rgba(224,108,67,0.28) !important; box-shadow: inset 4px 0 0 #e06c43 !important; }
    .code-line.kvfx-code-focus.is-teal { background: rgba(45,212,191,0.16) !important; box-shadow: inset 4px 0 0 #2dd4bf !important; }
  `;
  document.head.appendChild(style);

  const root = document.createElement('div');
  root.id = 'kest-vfx-root';
  root.setAttribute('popover', 'manual');
  const scrimT = document.createElement('div'); scrimT.className = 'kvfx-scrim';
  const scrimB = document.createElement('div'); scrimB.className = 'kvfx-scrim';
  const scrimL = document.createElement('div'); scrimL.className = 'kvfx-scrim';
  const scrimR = document.createElement('div'); scrimR.className = 'kvfx-scrim';
  const ring = document.createElement('div'); ring.className = 'kvfx-ring';
  const badge = document.createElement('div'); badge.className = 'kvfx-badge';
  const dot = document.createElement('span'); dot.className = 'kvfx-dot';
  const tagEl = document.createElement('span'); tagEl.className = 'kvfx-tag';
  const labelEl = document.createElement('span'); labelEl.className = 'kvfx-label';
  badge.append(dot, tagEl, labelEl);
  const chapter = document.createElement('div'); chapter.className = 'kvfx-chapter';
  const chPart = document.createElement('span'); chPart.className = 'kvfx-chapter-part';
  const chTitle = document.createElement('span'); chTitle.className = 'kvfx-chapter-title';
  chapter.append(chPart, chTitle);
  root.append(scrimT, scrimB, scrimL, scrimR, ring, badge, chapter);
  document.body.appendChild(root);

  function promote() {
    try {
      if (root.matches(':popover-open')) root.hidePopover();
      root.showPopover();
    } catch (_e) {}
  }
  promote();

  function unionRect(rects) {
    const valid = rects.filter(r => r && r.width > 1 && r.height > 1);
    if (!valid.length) return null;
    const vw = window.innerWidth, vh = window.innerHeight;
    const l = Math.max(4, Math.min(...valid.map(r => r.left)));
    const t = Math.max(4, Math.min(...valid.map(r => r.top)));
    const r = Math.min(vw - 4, Math.max(...valid.map(r => r.right)));
    const b = Math.min(vh - 4, Math.max(...valid.map(r => r.bottom)));
    if (r <= l + 2 || b <= t + 2) return null;
    return { left: l, top: t, right: r, bottom: b, width: r - l, height: b - t };
  }

  function applyBox(rect, opts) {
    const pad = opts.pad ?? 6;
    const vw = window.innerWidth, vh = window.innerHeight;
    const x1 = Math.max(2, rect.left - pad), y1 = Math.max(2, rect.top - pad);
    const x2 = Math.min(vw - 2, rect.right + pad), y2 = Math.min(vh - 2, rect.bottom + pad);
    const w = Math.max(8, x2 - x1), h = Math.max(8, y2 - y1);
    const opacityVal = opts.dim === false ? '0' : '';
    scrimT.style.cssText = `top:0;left:0;width:${vw}px;height:${y1}px;opacity:${opacityVal}`;
    scrimB.style.cssText = `top:${y2}px;left:0;width:${vw}px;height:${Math.max(0, vh - y2)}px;opacity:${opacityVal}`;
    scrimL.style.cssText = `top:${y1}px;left:0;width:${x1}px;height:${h}px;opacity:${opacityVal}`;
    scrimR.style.cssText = `top:${y1}px;left:${x2}px;width:${Math.max(0, vw - x2)}px;height:${h}px;opacity:${opacityVal}`;
    ring.classList.toggle('is-teal', opts.tone === 'teal');
    ring.style.top = `${y1}px`; ring.style.left = `${x1}px`; ring.style.width = `${w}px`; ring.style.height = `${h}px`;
    badge.classList.toggle('is-teal', opts.tone === 'teal');
    tagEl.textContent = opts.tag || '';
    tagEl.style.display = opts.tag ? '' : 'none';
    labelEl.textContent = opts.label || '';
    const prevTr = badge.style.transition;
    badge.style.transition = 'none';
    badge.style.left = '0px'; badge.style.top = '0px';
    const bw = Math.min(vw - 24, Math.ceil(badge.getBoundingClientRect().width) || 260);
    badge.style.transition = prevTr;
    let bx = opts.badgeAlign === 'right' ? (x2 - bw) : x1;
    bx = Math.max(12, Math.min(vw - bw - 12, bx));
    let by = y1 - 44;
    if (opts.badgePos === 'below' || by < 10) by = y2 + 12;
    if (by > vh - 54) by = Math.max(10, y1 + 12);
    badge.style.left = `${bx}px`; badge.style.top = `${by}px`;
    root.classList.add('kvfx-active');
  }

  function clearCodeFocus() {
    document.querySelectorAll('.code-line.kvfx-code-focus').forEach(n => {
      n.classList.remove('kvfx-code-focus'); n.classList.remove('is-teal');
    });
  }

  window.__kestVfx = {
    promote,
    setChapter(partLabel, titleText) {
      promote(); chPart.textContent = partLabel; chTitle.textContent = titleText; chapter.classList.add('is-visible');
    },
    clear() { clearCodeFocus(); root.classList.remove('kvfx-active'); },
    focusSelectors(selectors, opts = {}) {
      promote(); clearCodeFocus();
      const els = [];
      for (const s of selectors) { if (s) document.querySelectorAll(s).forEach(el => els.push(el)); }
      const rect = unionRect(els.map(e => e.getBoundingClientRect()));
      if (!rect) return false;
      applyBox(rect, opts);
      return true;
    },
    focusLines(startLine, endLine, opts = {}) {
      promote(); clearCodeFocus();
      const rows = [];
      for (let ln = startLine; ln <= endLine; ln++) {
        const row = document.querySelector(`#source-modal .code-line[data-line="${ln}"]`);
        if (row) {
          row.classList.add('kvfx-code-focus');
          if (opts.tone === 'teal') row.classList.add('is-teal');
          rows.push(row);
        }
      }
      if (!rows.length) return false;
      if (opts.scroll !== false) rows[Math.floor(rows.length / 2)].scrollIntoView({ behavior: 'auto', block: 'center' });
      const rect = unionRect(rows.map(r => r.getBoundingClientRect()));
      if (!rect) return false;
      applyBox(rect, { pad: 3, ...opts });
      return true;
    },
  };
}
"""


def _require_bin(name: str) -> str:
    found = shutil.which(name)
    if not found:
        raise FileNotFoundError(f"Required executable not found on PATH: {name}")
    return found


def wait_server(url: str, timeout_s: float = 30.0) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme: {parsed.scheme!r}")
    deadline = time.time() + timeout_s
    while time.time() < deadline:
        try:
            with urllib.request.urlopen(f"{url}/api/meta", timeout=2) as r:  # noqa: S310 - scheme validated above
                if r.status == 200:
                    return
        except (OSError, urllib.error.URLError):
            time.sleep(0.5)
    raise RuntimeError(f"Workbench server not ready at {url}")


def ffprobe_duration(path: Path) -> float:
    proc = subprocess.run(
        [
            _require_bin("ffprobe"),
            "-v",
            "error",
            "-show_entries",
            "format=duration",
            "-of",
            "default=noprint_wrappers=1:nokey=1",
            str(path),
        ],
        capture_output=True,
        text=True,
        check=True,
    )
    return float(proc.stdout.strip())


async def synth_all_audio(
    scenes: list[Scene],
    audio_dir: Path,
    voice: str,
    fallback_voice: str,
    rate: str,
    refresh_tts: bool,
) -> dict[str, tuple[Path, float]]:
    audio_dir.mkdir(parents=True, exist_ok=True)
    out: dict[str, tuple[Path, float]] = {}
    for sc in scenes:
        mp3 = audio_dir / f"{sc.id}.mp3"
        if not refresh_tts and mp3.exists() and mp3.stat().st_size > 1024:
            dur = ffprobe_duration(mp3)
            out[sc.id] = (mp3, dur)
            print(f"  [tts] {sc.id}: {dur:.2f}s (cached)")
            continue
        last_exc: Exception | None = None
        for attempt in range(1, 9):
            voice_try = voice if attempt <= 6 else fallback_voice
            try:
                comm = edge_tts.Communicate(sc.narration, voice_try, rate=rate)
                await comm.save(str(mp3))
                if not mp3.exists() or mp3.stat().st_size < 1024:
                    raise RuntimeError("Empty MP3 produced")
                last_exc = None
                break
            except Exception as exc:  # noqa: BLE001 - retry transient edge-tts websocket/HTTP errors
                last_exc = exc
                print(f"  [tts retry {attempt}/8 ({voice_try})] {sc.id}: {type(exc).__name__}")
                if mp3.exists():
                    mp3.unlink()
                await asyncio.sleep(min(8.0, 1.5 * attempt))
        if last_exc is not None:
            raise last_exc
        dur = ffprobe_duration(mp3)
        out[sc.id] = (mp3, dur)
        print(f"  [tts] {sc.id}: {dur:.2f}s")
        await asyncio.sleep(0.8)
    return out


def format_srt_ts(seconds: float) -> str:
    ms = max(0, round(seconds * 1000))
    h, rem = divmod(ms, 3_600_000)
    m, rem = divmod(rem, 60_000)
    s, ms = divmod(rem, 1000)
    return f"{h:02d}:{m:02d}:{s:02d},{ms:03d}"


def split_mobile_cues(text: str, max_chars: int = 64) -> list[str]:
    words = text.split()
    chunks: list[str] = []
    cur: list[str] = []
    cur_len = 0
    for w in words:
        add_len = len(w) + (1 if cur else 0)
        if cur and (cur_len + add_len > max_chars):
            chunks.append(" ".join(cur))
            cur = [w]
            cur_len = len(w)
        else:
            cur.append(w)
            cur_len += add_len
            if w.endswith((".", "!", "?", "—", ":")) and cur_len >= 28:
                chunks.append(" ".join(cur))
                cur = []
                cur_len = 0
    if cur:
        chunks.append(" ".join(cur))
    return chunks


def write_srt(out_srt: Path, timings: list[tuple[Scene, float, float]]) -> None:
    lines: list[str] = []
    idx = 1
    for sc, start, end in timings:
        chunks = split_mobile_cues(sc.narration, max_chars=64)
        total_chars = max(1, sum(len(c) for c in chunks))
        dur = max(0.5, end - start)
        cursor = start
        for c_idx, chunk in enumerate(chunks):
            c_dur = dur * (len(chunk) / total_chars)
            c_end = end if c_idx == len(chunks) - 1 else cursor + c_dur
            lines.append(str(idx))
            lines.append(f"{format_srt_ts(cursor)} --> {format_srt_ts(c_end)}")
            lines.append(chunk)
            lines.append("")
            idx += 1
            cursor = c_end
    out_srt.write_text("\n".join(lines), encoding="utf-8")


def vfx_clear(page: Page) -> None:
    page.evaluate("() => window.__kestVfx?.clear()")


def vfx_chapter(page: Page, part: str, title: str) -> None:
    page.evaluate("([p, t]) => window.__kestVfx?.setChapter(p, t)", [part, title])


def vfx_promote(page: Page) -> None:
    page.evaluate("() => window.__kestVfx?.promote()")


def vfx_focus(
    page: Page,
    selectors: list[str],
    *,
    tag: str = "",
    label: str = "",
    tone: str = "accent",
    pad: int = 6,
    badge_pos: str = "above",
    badge_align: str = "left",
    dim: bool = True,
) -> None:
    page.evaluate(
        "([sels, opts]) => window.__kestVfx?.focusSelectors(sels, opts)",
        [
            selectors,
            {
                "tag": tag,
                "label": label,
                "tone": tone,
                "pad": pad,
                "badgePos": badge_pos,
                "badgeAlign": badge_align,
                "dim": dim,
            },
        ],
    )


def vfx_lines(
    page: Page,
    start_ln: int,
    end_ln: int,
    *,
    tag: str = "",
    label: str = "",
    tone: str = "accent",
    badge_pos: str = "above",
    dim: bool = True,
    scroll: bool = True,
) -> None:
    page.evaluate(
        "([a, b, opts]) => window.__kestVfx?.focusLines(a, b, opts)",
        [
            start_ln,
            end_ln,
            {
                "tag": tag,
                "label": label,
                "tone": tone,
                "badgePos": badge_pos,
                "dim": dim,
                "scroll": scroll,
            },
        ],
    )


def scroll_in_container(
    page: Page, container_sel: str, target_sel: str, block: str = "center", duration_ms: int = 450
) -> None:
    page.evaluate(
        """async ({ contSel, tgtSel, block, ms }) => {
            const c = document.querySelector(contSel);
            const t = document.querySelector(tgtSel);
            if (!c || !t) return;
            const cr = c.getBoundingClientRect();
            const tr = t.getBoundingClientRect();
            const relTop = tr.top - cr.top + c.scrollTop;
            let desired = block === 'start'
              ? relTop - 18
              : relTop - Math.max(18, (c.clientHeight - Math.min(tr.height, c.clientHeight * 0.85)) / 2);
            const maxY = Math.max(0, c.scrollHeight - c.clientHeight);
            desired = Math.max(0, Math.min(maxY, desired));
            const start = c.scrollTop;
            const t0 = performance.now();
            await new Promise((resolve) => {
                const tick = (now) => {
                    const p = Math.min(1, (now - t0) / ms);
                    const ease = p < 0.5 ? 2*p*p : 1 - Math.pow(-2*p + 2, 2)/2;
                    c.scrollTop = start + (desired - start) * ease;
                    if (p < 1) requestAnimationFrame(tick);
                    else resolve();
                };
                requestAnimationFrame(tick);
            });
        }""",
        {"contSel": container_sel, "tgtSel": target_sel, "block": block, "ms": duration_ms},
    )


def smooth_scroll(page: Page, selector: str, to_y: int, duration_ms: int = 600) -> None:
    page.evaluate(
        """async ({ sel, y, ms }) => {
            const el = document.querySelector(sel);
            if (!el) return;
            const start = el.scrollTop;
            const maxY = Math.max(0, el.scrollHeight - el.clientHeight);
            const target = y < 0 ? maxY : Math.min(maxY, y);
            const t0 = performance.now();
            await new Promise((resolve) => {
                const tick = (now) => {
                    const p = Math.min(1, (now - t0) / ms);
                    const ease = p < 0.5 ? 2*p*p : 1 - Math.pow(-2*p + 2, 2)/2;
                    el.scrollTop = start + (target - start) * ease;
                    if (p < 1) requestAnimationFrame(tick);
                    else resolve();
                };
                requestAnimationFrame(tick);
            });
        }""",
        {"sel": selector, "y": to_y, "ms": duration_ms},
    )


def tag_sections(page: Page) -> None:
    page.evaluate(
        """() => {
            document.querySelectorAll('#tab-manifest .section-title').forEach(el => {
                const txt = (el.textContent || '').toLowerCase();
                if (txt.includes('agent charters')) el.dataset.ksec = 'charters';
                else if (txt.includes('coi groups')) el.dataset.ksec = 'coi';
                else if (txt.includes('quarantine schemas')) el.dataset.ksec = 'quarantine';
            });
            document.querySelectorAll('#tab-policies .section-title').forEach(el => {
                if ((el.textContent || '').toLowerCase().includes('inbuilt kernel')) el.dataset.ksec = 'inbuilt';
            });
            document.querySelectorAll('#tab-policies .spec-card').forEach(el => {
                const txt = (el.textContent || '');
                if (txt.includes('forbid-web-search-after-sensitive')) el.dataset.kcard = 'forbid-web';
                else if (txt.includes('LETHAL_TRIFECTA_BLOCK')) el.dataset.kcard = 'trifecta';
                else if (txt.includes('CHINESE_WALL_CONFLICT')) el.dataset.kcard = 'chinese-wall';
            });
            document.querySelectorAll('#tab-manifest .spec-card').forEach(el => {
                const txt = (el.textContent || '').trim();
                if (txt.startsWith('orchestrator')) el.dataset.kcard = 'orchestrator';
                else if (txt.startsWith('researcher')) el.dataset.kcard = 'researcher';
                else if (txt.startsWith('compliance-writer')) el.dataset.kcard = 'compliance-writer';
            });
            document.querySelectorAll('#manifest-guide-body .gm-section').forEach((sec, idx) => {
                sec.dataset.gmSec = String(idx + 1);
            });
            document.querySelectorAll('#manifest-guide-body .gm-section[data-gm-sec="5"] tbody tr').forEach((tr, idx) => {
                tr.dataset.zmRow = String(idx + 1);
            });
        }"""
    )


def wait_until(page: Page, t0: float, target: float) -> None:
    while (time.monotonic() - t0) < target:
        page.wait_for_timeout(40)


def record_part1(
    url: str,
    scenes: list[Scene],
    audio_map: dict[str, tuple[Path, float]],
    tmp_dir: Path,
    chrome_path: str | None,
) -> tuple[Path, list[tuple[Scene, float, float]]]:
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    by_id = {sc.id: sc for sc in scenes}
    timings: list[tuple[Scene, float, float]] = []

    with sync_playwright() as p:
        launch_kwargs: dict[str, Any] = {"headless": True}
        if chrome_path:
            launch_kwargs["executable_path"] = chrome_path
        browser = p.chromium.launch(**launch_kwargs)
        ctx = browser.new_context(
            viewport={"width": 1280, "height": 720},
            device_scale_factor=1,
            color_scheme="light",
            record_video_dir=str(tmp_dir),
            record_video_size={"width": 1280, "height": 720},
        )
        page = ctx.new_page()
        t0 = time.monotonic()

        def begin(sc_id: str) -> tuple[Scene, float]:
            sc = by_id[sc_id]
            start = time.monotonic() - t0
            print(f"  [P1 rec] {sc.id} @ {start:.2f}s (audio {audio_map[sc.id][1]:.2f}s)")
            return sc, start

        def finish(sc: Scene, start: float, pad: float = 0.55) -> None:
            wait_until(page, t0, start + audio_map[sc.id][1] + pad)
            timings.append((sc, start, start + audio_map[sc.id][1]))

        page.goto(url, wait_until="networkidle")
        page.wait_for_selector("#new-conv-btn")
        page.click("#new-conv-btn")
        page.wait_for_selector("#start-demo-btn")
        page.evaluate(
            "() => { const m = document.querySelector('meta[name=\"color-scheme\"]'); if (m) m.content = 'light'; }"
        )
        page.evaluate(VFX_BOOTSTRAP_JS)
        page.wait_for_timeout(300)

        # S01: Overview & Layout
        sc, s = begin("s01_intro")
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        vfx_focus(
            page,
            [".site-brand", "#status-strip"],
            tag="KEST v2.2",
            label="Fail-Closed Multi-Agent Security Kernel",
            badge_pos="below",
        )
        wait_until(page, t0, s + 6.2)
        vfx_focus(
            page,
            ["#sidebar"],
            tag="LEFT RAIL",
            label="Each Conversation = Isolated PostgreSQL Session",
            badge_pos="below",
            pad=2,
        )
        wait_until(page, t0, s + 10.9)
        vfx_focus(
            page,
            ["#pane-chat"],
            tag="CENTER",
            label="Agent Chat + 16-Step Golden E2E Walkthrough",
            badge_pos="below",
            pad=2,
        )
        wait_until(page, t0, s + 13.1)
        vfx_focus(
            page,
            ["#model-select"],
            tag="LLM ADAPTER",
            label="OpenRouter Free or Deterministic Mock LLM",
            badge_pos="above",
            badge_align="right",
            pad=5,
        )
        wait_until(page, t0, s + 17.2)
        vfx_focus(
            page,
            [".tab-btn[data-tab='taints']", ".tab-btn[data-tab='ledgers']", ".tab-btn[data-tab='audit']"],
            tag="LIVE RUNTIME",
            label="State · Ledger · Audit",
            tone="teal",
            badge_pos="below",
            pad=4,
        )
        wait_until(page, t0, s + 20.3)
        vfx_focus(
            page,
            [".tab-btn[data-tab='manifest']", ".tab-btn[data-tab='policies']", ".tab-btn[data-tab='guide']"],
            tag="CONFIGURATION",
            label="Manifest · Policies · Integration Guide",
            badge_pos="below",
            badge_align="right",
            pad=4,
        )
        finish(sc, s)

        # S02: Policies Tab & 12 Inbuilt Invariants
        sc, s = begin("s02_policies")
        vfx_clear(page)
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        page.click("#sidebar-toggle")
        page.wait_for_timeout(220)
        page.click(".tab-btn[data-tab='policies']")
        page.wait_for_selector("#tab-policies .spec-card.is-inbuilt")
        tag_sections(page)
        vfx_focus(
            page,
            [".tab-btn[data-tab='policies']"],
            tag="POLICIES TAB",
            label="4-Layer Fail-Closed Evaluation Order",
            badge_pos="below",
            badge_align="right",
            pad=4,
        )
        wait_until(page, t0, s + 5.8)
        scroll_in_container(page, ".tab-body", "#tab-policies .section-title[data-ksec='inbuilt']", "start", 480)
        vfx_focus(
            page,
            ["#tab-policies .section-title[data-ksec='inbuilt']"],
            tag="LAYER 1",
            label="12 Inbuilt Rust & Store Kernel Invariants",
            tone="teal",
            badge_pos="above",
            pad=5,
        )
        wait_until(page, t0, s + 9.5)
        smooth_scroll(page, ".tab-body", 0, 480)
        vfx_focus(
            page,
            ["#tab-policies .spec-card[data-kcard='forbid-web']"],
            tag="LAYER 2",
            label="Explicit Cedar forbid (Overrides Any permit)",
            badge_pos="below",
            pad=5,
        )
        wait_until(page, t0, s + 11.7)
        vfx_focus(
            page,
            ["#tab-policies .spec-grid:first-of-type"],
            tag="LAYER 3",
            label="4 Signed Cedar permit Rules",
            tone="teal",
            badge_pos="below",
            pad=4,
        )
        wait_until(page, t0, s + 13.2)
        vfx_focus(
            page,
            [".pane-right .tabs"],
            tag="LAYER 4",
            label="No Matching Rule → Default Deny",
            badge_pos="below",
            badge_align="right",
            pad=4,
        )
        wait_until(page, t0, s + 15.1)
        scroll_in_container(page, ".tab-body", "#tab-policies .spec-card[data-kcard='forbid-web']", "center", 420)
        vfx_focus(
            page,
            ["#tab-policies .spec-card[data-kcard='forbid-web']"],
            tag="CUSTOM FORBID",
            label="Blocks web_search Once sensitive_data Is Active",
            badge_pos="below",
            pad=5,
        )
        wait_until(page, t0, s + 21.7)
        tri = page.locator("#tab-policies .spec-card.is-inbuilt", has_text="LETHAL_TRIFECTA_BLOCK").first
        scroll_in_container(page, ".tab-body", "#tab-policies .spec-card[data-kcard='trifecta']", "center", 420)
        tri.hover()
        page.wait_for_timeout(180)
        vfx_focus(
            page,
            [
                "#tab-policies .spec-card[data-kcard='trifecta']",
                "#tab-policies .spec-card[data-kcard='chinese-wall']",
                "#hover-detail-card",
            ],
            tag="INBUILT",
            label="Cannot Be Disabled by Any Cedar permit",
            badge_pos="above",
            badge_align="right",
            dim=False,
            pad=5,
        )
        finish(sc, s)

        # S03: Full Manifest Reference Guide
        sc, s = begin("s03_manifest_guide")
        page.mouse.move(10, 10)
        vfx_clear(page)
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        page.click(".tab-btn[data-tab='manifest']")
        page.wait_for_selector("#tab-manifest .btn.ghost")
        tag_sections(page)
        page.locator("#tab-manifest .btn.ghost", has_text="Full Guide").click()
        page.wait_for_selector("#manifest-guide-modal[open]")
        tag_sections(page)
        vfx_promote(page)
        vfx_focus(
            page,
            ["#manifest-guide-body .gm-lead"],
            tag="MANIFEST v2.0",
            label="Ed25519-Signed Fail-Closed Security Contract",
            badge_pos="below",
            pad=6,
        )
        for offset, sec_no, tag, label, tone, pos in [
            (4.4, 1, "SECTION 01", "Bundle Header · Anti-Rollback & Expiry", "accent", "below"),
            (15.7, 2, "SECTION 02", "coi_groups · Geo Barriers (US / EU / CN / ROW)", "teal", "below"),
            (22.5, 3, "SECTION 03", "quarantine_schemas · Strict Tainted Returns", "accent", "below"),
            (27.1, 4, "SECTION 04", "tool_registry · Sensitivity, Taints, Egress & Mutation", "accent", "below"),
            (32.4, 5, "SECTION 05", "zone_mode · How Data Zones Are Checked", "teal", "above"),
        ]:
            wait_until(page, t0, s + offset)
            scroll_in_container(
                page, "#manifest-guide-body", f"#manifest-guide-body .gm-section[data-gm-sec='{sec_no}']", "start", 420
            )
            vfx_focus(
                page,
                [f"#manifest-guide-body .gm-section[data-gm-sec='{sec_no}']"],
                tag=tag,
                label=label,
                tone=tone,
                badge_pos=pos,
                pad=6,
            )

        wait_until(page, t0, s + 35.2)
        vfx_focus(
            page,
            ["#manifest-guide-body tr[data-zm-row='1']"],
            tag='kind: "none"',
            label="Shared Hallway · Usable by All Regions",
            tone="teal",
            badge_pos="below",
            pad=4,
        )
        wait_until(page, t0, s + 38.0)
        vfx_focus(
            page,
            ["#manifest-guide-body tr[data-zm-row='2']"],
            tag='kind: "static"',
            label="One Fixed Room · Always Locks That Zone",
            badge_pos="below",
            pad=4,
        )
        wait_until(page, t0, s + 39.7)
        vfx_focus(
            page,
            [f"#manifest-guide-body tr[data-zm-row='{i}']" for i in range(3, 9)],
            tag='kind: "two_phase"',
            label="Checks Input Pre-Call & Output Post-Response",
            badge_pos="above",
            pad=4,
        )
        wait_until(page, t0, s + 45.3)
        scroll_in_container(page, "#manifest-guide-body", "#manifest-guide-body .gm-section[data-gm-sec='6']", "start", 420)
        vfx_focus(
            page,
            ["#manifest-guide-body .gm-section[data-gm-sec='6']"],
            tag="SECTION 06",
            label="agents · Hard Per-Agent Charter Ceilings & max_depth",
            badge_pos="above",
            pad=6,
        )
        finish(sc, s)

        # S04: Raw manifest.json & policy.cedar
        sc, s = begin("s04_raw_json")
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        vfx_focus(
            page,
            ["#guide-modal-view-json-btn"],
            tag="VIEW JSON",
            label="Open Clean Syntax-Highlighted Source",
            badge_pos="below",
            badge_align="right",
            pad=5,
        )
        wait_until(page, t0, s + 0.9)
        page.click("#guide-modal-view-json-btn")
        page.wait_for_selector("#source-modal[open]")
        vfx_promote(page)
        vfx_focus(
            page,
            ["#source-modal .code-viewer"],
            tag="manifest.json",
            label="Read-Only Syntax-Highlighted View",
            badge_pos="below",
            dim=False,
            pad=3,
        )
        wait_until(page, t0, s + 4.7)
        vfx_focus(
            page,
            ["#source-modal .code-line[data-line='1'] .code-gutter", "#source-modal .code-line[data-line='12'] .code-gutter"],
            tag="GUTTER",
            label="Line Numbers for Direct Policy References",
            badge_pos="below",
            pad=4,
        )
        wait_until(page, t0, s + 6.5)
        vfx_focus(
            page,
            ["#modal-copy-btn"],
            tag="COPY",
            label="One-Click Copy to Clipboard",
            tone="teal",
            badge_pos="below",
            badge_align="right",
            pad=5,
        )
        wait_until(page, t0, s + 9.0)
        page.click("#modal-src-cedar-btn")
        page.wait_for_timeout(140)
        vfx_focus(
            page,
            ["#modal-src-cedar-btn"],
            tag="policy.cedar",
            label="Inspect Signed Cedar Rules in Same Modal",
            tone="teal",
            badge_pos="below",
            pad=5,
        )
        wait_until(page, t0, s + 11.4)
        vfx_focus(
            page,
            ["#source-modal .code-viewer"],
            tag="BOTH ARTIFACTS",
            label="manifest.json + policy.cedar Side by Side",
            tone="teal",
            dim=False,
            badge_pos="below",
            pad=3,
        )
        finish(sc, s)

        # S05: Charters, coi:regions & research_summary_v1
        sc, s = begin("s05_charters_coi_schema")
        page.keyboard.press("Escape")
        page.mouse.move(10, 10)
        vfx_clear(page)
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        tag_sections(page)
        scroll_in_container(page, ".tab-body", "#tab-manifest .section-title[data-ksec='charters']", "start", 400)
        wait_until(page, t0, s + 1.8)
        vfx_focus(
            page,
            ["#tab-manifest .spec-card[data-kcard='orchestrator']"],
            tag="ORCHESTRATOR",
            label="5 Tools · 4 Geo Zones · max_depth: 1",
            badge_pos="below",
            pad=5,
        )
        wait_until(page, t0, s + 5.6)
        vfx_focus(
            page,
            ["#tab-manifest .spec-card[data-kcard='researcher']", "#tab-manifest .spec-card[data-kcard='compliance-writer']"],
            tag="LEAF SUBAGENTS",
            label="Isolated Sandboxes · max_depth: 0",
            tone="teal",
            badge_pos="below",
            pad=5,
        )
        wait_until(page, t0, s + 10.6)
        scroll_in_container(page, ".tab-body", "#tab-manifest .section-title[data-ksec='coi']", "start", 380)
        vfx_focus(
            page,
            ["#tab-manifest .spec-card[aria-label^='regions COI']"],
            tag="COI GROUPS",
            label="Click coi:regions for Geo Barrier Details",
            tone="teal",
            badge_pos="above",
            pad=5,
        )
        wait_until(page, t0, s + 11.6)
        page.locator("#tab-manifest .spec-card[aria-label^='regions COI']").click()
        page.wait_for_selector("#source-modal[open]")
        vfx_promote(page)
        vfx_lines(page, 6, 8, tag="coi:regions", label="US, EU, CN, ROW — Mutually Exclusive Zones", tone="teal", badge_pos="below")
        wait_until(page, t0, s + 20.1)
        vfx_focus(
            page,
            ["#source-modal-explainer"],
            tag="SHARED TOOLS",
            label="web_search Is Un-Zoned · Sensitivity Tracked Separately",
            tone="teal",
            badge_pos="below",
            pad=4,
        )
        wait_until(page, t0, s + 25.9)
        page.keyboard.press("Escape")
        page.mouse.move(10, 10)
        vfx_clear(page)
        scroll_in_container(page, ".tab-body", "#tab-manifest .section-title[data-ksec='quarantine']", "center", 320)
        page.wait_for_timeout(180)
        page.locator("#tab-manifest .spec-card[aria-label^='research_summary_v1']").click()
        page.wait_for_selector("#source-modal[open]")
        vfx_promote(page)
        vfx_lines(page, 10, 29, tag="research_summary_v1", label="Strict Enum-Constrained Upward Return Schema", badge_pos="below", dim=False)
        wait_until(page, t0, s + 34.3)
        vfx_lines(page, 12, 22, tag="NO FREE TEXT", label="additionalProperties: false + Closed Enums", badge_pos="below", scroll=False)
        finish(sc, s)

        page.keyboard.press("Escape")
        page.mouse.move(10, 10)
        vfx_clear(page)
        smooth_scroll(page, ".tab-body", 0, 350)

        # S06–S10: Five minimal tools
        sc, s = begin("s06_tool_save_note")
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        vfx_focus(page, ["#tab-manifest .spec-card[aria-label^='save_note']"], tag="TOOL 1/5", label="save_note · Clean Mocked Baseline", badge_pos="below", pad=5)
        wait_until(page, t0, s + 2.9)
        page.locator("#tab-manifest .spec-card[aria-label^='save_note']").first.click()
        page.wait_for_selector("#source-modal[open]")
        vfx_promote(page)
        vfx_lines(page, 32, 38, tag="save_note (mock)", label="Baseline Internal Tool", badge_pos="below", dim=False)
        wait_until(page, t0, s + 7.7)
        vfx_lines(page, 33, 37, tag="CLEAN PROFILE", label="public · no taint · no egress · no mutation · none", tone="teal", badge_pos="below", scroll=False)
        wait_until(page, t0, s + 13.4)
        vfx_focus(page, ["#source-modal-explainer"], tag="TWO ROLES", label="Powers compliance-writer & Post-Lock Probe", badge_pos="below", pad=4)
        finish(sc, s)

        page.keyboard.press("Escape")
        page.mouse.move(10, 10)
        sc, s = begin("s07_tool_web_search")
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        page.locator("#tab-manifest .spec-card[aria-label^='web_search']").first.click()
        page.wait_for_selector("#source-modal[open]")
        vfx_promote(page)
        vfx_focus(page, ["#source-modal-explainer"], tag="TOOL 2/5 · LIVE MCP", label="open-websearch via DuckDuckGo (No URL Fetch)", tone="teal", badge_pos="below", pad=4)
        wait_until(page, t0, s + 7.3)
        vfx_lines(page, 40, 41, tag="TAINT SOURCE", label='public + adds_taints: ["untrusted_input"]', badge_pos="below", scroll=True)
        wait_until(page, t0, s + 11.3)
        vfx_lines(page, 44, 44, tag='zone_mode: "none"', label="Shared Across US, EU, CN & ROW", tone="teal", badge_pos="below", scroll=False)
        wait_until(page, t0, s + 14.5)
        vfx_lines(page, 39, 45, tag="CEDAR FORBID", label="Blocked by policy4 After sensitive_data Read", badge_pos="below", dim=False, scroll=False)
        finish(sc, s)

        page.keyboard.press("Escape")
        page.mouse.move(10, 10)
        sc, s = begin("s08_tool_crm_search")
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        page.locator("#tab-manifest .spec-card[aria-label^='crm_search']").first.click()
        page.wait_for_selector("#source-modal[open]")
        vfx_promote(page)
        vfx_lines(page, 47, 53, tag="TOOL 3/5 · SENSITIVE", label="sensitive_data Taint + two_phase Geo Barrier", badge_pos="below", dim=False)
        wait_until(page, t0, s + 8.5)
        vfx_lines(page, 54, 55, tag="PRE-CALL INPUT", label="request_arg_pointer checks /account_id", tone="teal", badge_pos="below", scroll=True)
        wait_until(page, t0, s + 12.1)
        vfx_lines(page, 56, 56, tag="POST-RESPONSE OUTPUT", label="pointer scans /records/*/account_id Before LLM Sees It", badge_pos="below", scroll=False)
        wait_until(page, t0, s + 16.6)
        vfx_lines(page, 57, 63, tag="ZONE MAP + CAP", label="US / EU / CN / ROW · max_response_bytes: 8192", tone="teal", badge_pos="above", scroll=False)
        finish(sc, s)

        page.keyboard.press("Escape")
        page.mouse.move(10, 10)
        sc, s = begin("s09_tool_send_email")
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        page.locator("#tab-manifest .spec-card[aria-label^='send_email']").first.click()
        page.wait_for_selector("#source-modal[open]")
        vfx_promote(page)
        vfx_lines(page, 69, 69, tag="TOOL 4/5 · EGRESS", label='egress_class: "explicit_egress"', badge_pos="below", scroll=True)
        wait_until(page, t0, s + 6.0)
        vfx_focus(page, ["#source-modal-explainer"], tag="CLEAN ROOT", label="Allowed by Cedar policy1 (org:allow-clean-egress)", tone="teal", badge_pos="below", pad=4)
        wait_until(page, t0, s + 9.3)
        vfx_lines(page, 66, 72, tag="LETHAL TRIFECTA", label="untrusted + sensitive → Blocked Pre-Socket", badge_pos="above", scroll=False)
        finish(sc, s)

        page.keyboard.press("Escape")
        page.mouse.move(10, 10)
        sc, s = begin("s10_tool_grant_iam")
        vfx_chapter(page, "Part 1 · Guide", sc.chapter)
        page.locator("#tab-manifest .spec-card[aria-label^='grant_iam_role']").first.click()
        page.wait_for_selector("#source-modal[open]")
        vfx_promote(page)
        vfx_lines(page, 74, 77, tag="TOOL 5/5 · MUTATION", label='sensitive + mutation_class: "privileged_mutation"', badge_pos="below", scroll=True)
        wait_until(page, t0, s + 5.4)
        vfx_focus(page, ["#source-modal-explainer"], tag="CONFUSED DEPUTY", label="Requires Signed Single-Use v2.0 Human Approval", badge_pos="below", pad=4)
        finish(sc, s, pad=1.2)

        raw_video_path = Path(page.video.path()) if page.video else None
        ctx.close()
        browser.close()

    if raw_video_path is None or not raw_video_path.exists():
        raise RuntimeError("Playwright failed to save Part 1 raw video")
    return raw_video_path, timings


def mux_mp4(
    raw_webm: Path,
    audio_map: dict[str, tuple[Path, float]],
    timings: list[tuple[Scene, float, float]],
    out_mp4: Path,
    out_srt: Path,
) -> None:
    write_srt(out_srt, timings)
    ffmpeg = _require_bin("ffmpeg")
    cmd = [ffmpeg, "-y", "-loglevel", "warning", "-i", str(raw_webm)]
    for sc, _, _ in timings:
        cmd.extend(["-i", str(audio_map[sc.id][0])])
    cmd.extend(["-i", str(out_srt)])

    filter_parts: list[str] = []
    mix_labels: list[str] = []
    for idx, (_, start, _) in enumerate(timings, 1):
        delay_ms = max(0, round(start * 1000))
        lbl = f"a{idx}"
        filter_parts.append(f"[{idx}:a]adelay={delay_ms}:all=1,aresample=44100[{lbl}]")
        mix_labels.append(f"[{lbl}]")
    filter_parts.append(
        f"{''.join(mix_labels)}amix=inputs={len(mix_labels)}:normalize=0:dropout_transition=0,loudnorm=I=-16:TP=-1.5:LRA=11[aout]"
    )
    srt_idx = len(timings) + 1
    cmd.extend(
        [
            "-filter_complex",
            ";".join(filter_parts),
            "-map",
            "0:v:0",
            "-map",
            "[aout]",
            "-map",
            f"{srt_idx}:0",
            "-c:v",
            "libx264",
            "-profile:v",
            "high",
            "-level",
            "4.1",
            "-pix_fmt",
            "yuv420p",
            "-preset",
            "medium",
            "-crf",
            "19",
            "-g",
            "60",
            "-r",
            "30",
            "-c:a",
            "aac",
            "-profile:a",
            "aac_low",
            "-ar",
            "44100",
            "-ac",
            "1",
            "-b:a",
            "160k",
            "-c:s",
            "mov_text",
            "-metadata:s:s:0",
            "language=eng",
            "-movflags",
            "+faststart",
            str(out_mp4),
        ]
    )
    subprocess.run(cmd, check=True)


def extract_checks(out_mp4: Path, checks_dir: Path, timings: list[tuple[Scene, float, float]]) -> None:
    checks_dir.mkdir(parents=True, exist_ok=True)
    ch = {sc.id: st for sc, st, _ in timings}
    dur = ffprobe_duration(out_mp4)
    picks = [
        ("p1_s01_tabs", ch["s01_intro"] + 18.0),
        ("p1_s03_sec01", ch["s03_manifest_guide"] + 8.0),
        ("p1_s03_sec02", ch["s03_manifest_guide"] + 18.0),
        ("p1_s03_sec05_twophase", ch["s03_manifest_guide"] + 41.5),
        ("p1_s04_cedar", ch["s04_raw_json"] + 12.5),
        ("p1_s05_coi_modal", ch["s05_charters_coi_schema"] + 15.0),
        ("p1_s08_crm_twophase", ch["s08_tool_crm_search"] + 19.0),
    ]
    ffmpeg = _require_bin("ffmpeg")
    for label, ts in picks:
        t = max(0.5, min(dur - 0.5, ts))
        subprocess.run(
            [ffmpeg, "-y", "-loglevel", "error", "-ss", f"{t:.2f}", "-i", str(out_mp4), "-frames:v", "1", str(checks_dir / f"{label}.png")],
            check=True,
        )


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build Part 1 (Guide) Kest v2.2 narrated video (1280x720 16:9).")
    p.add_argument("--prompts", type=Path, default=DEFAULT_PROMPTS)
    p.add_argument("--url", default=DEFAULT_URL)
    p.add_argument("--out-dir", type=Path, default=DEFAULT_OUT_DIR)
    p.add_argument("--chrome", default=None, help="Optional path to Chromium/chrome-headless-shell executable.")
    p.add_argument("--refresh-tts", action="store_true", help="Re-synthesize cached TTS MP3 segments.")
    p.add_argument("--skip-checks", action="store_true", help="Skip extracting verification PNG frames.")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    out_dir: Path = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    out_mp4 = out_dir / "kest_v2_part1_guide.mp4"
    out_srt = out_dir / "kest_v2_part1_guide.srt"
    audio_dir = out_dir / "cache" / "audio_part1"
    raw_dir = out_dir / "cache" / "raw_part1"
    checks_dir = out_dir / "checks"

    voice, fallback, rate, scenes = load_prompt_config(args.prompts.resolve())
    wait_server(args.url)
    print(f"1/3 Synthesizing {len(scenes)} narration segments ({voice})...")
    audio_map = asyncio.run(synth_all_audio(scenes, audio_dir, voice, fallback, rate, args.refresh_tts))
    total_narr = sum(d for _, d in audio_map.values())
    print(f"    Total narration: {total_narr:.2f}s ({total_narr / 60:.2f} min)")

    print("2/3 Recording 1280x720 mobile-friendly Playwright guide...")
    raw_webm, timings = record_part1(args.url, scenes, audio_map, raw_dir, args.chrome)

    print(f"3/3 Muxing {out_mp4.name}...")
    mux_mp4(raw_webm, audio_map, timings, out_mp4, out_srt)
    if not args.skip_checks:
        extract_checks(out_mp4, checks_dir, timings)

    dur = ffprobe_duration(out_mp4)
    print(
        json.dumps(
            {
                "output_mp4": str(out_mp4),
                "output_srt": str(out_srt),
                "duration_sec": round(dur, 2),
                "narration_sec": round(total_narr, 2),
                "size_mb": round(out_mp4.stat().st_size / (1024 * 1024), 2),
                "chapters": [{"id": sc.id, "start": round(st, 2), "title": sc.chapter} for sc, st, _ in timings],
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
