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
from playwright.sync_api import Page, Route, sync_playwright

HERE = Path(__file__).resolve().parent
DEFAULT_PROMPTS = HERE / "prompts" / "part2-demo.json"
DEFAULT_OUT_DIR = HERE / "out"
DEFAULT_URL = "http://127.0.0.1:8787"


@dataclass(frozen=True)
class Turn:
    id: str
    num: str
    title: str
    kind: str  # intro | prompt | direct | approval | replay | audit
    tone: str  # allow | deny | info
    expected_badge: str
    display_prompt: str
    backend_prompt: str
    why_line: str
    expect_vo: str
    explain_vo: str
    state_peek: bool = False
    state_label: str = ""
    mcp_logs_peek: bool = False
    expand_mcp_tool: str = ""
    mcp_label: str = ""
    direct_label: str = ""
    approval_version: str = ""


def load_prompt_config(path: Path) -> tuple[str, str, str, str, list[Turn]]:
    raw: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    voice = str(raw.get("voice", "en-US-AndrewNeural"))
    fallback = str(raw.get("fallback_voice", "en-US-AndrewMultilingualNeural"))
    rate = str(raw.get("rate", "+5%"))
    outro_vo = str(raw.get("outro_vo", ""))
    turns = [
        Turn(
            id=str(item["id"]),
            num=str(item["num"]),
            title=str(item["title"]),
            kind=str(item["kind"]),
            tone=str(item["tone"]),
            expected_badge=str(item["expected_badge"]),
            display_prompt=str(item.get("display_prompt", "")),
            backend_prompt=str(item.get("backend_prompt", "")),
            why_line=str(item.get("why_line", "")),
            expect_vo=str(item.get("expect_vo", "")),
            explain_vo=str(item.get("explain_vo", "")),
            state_peek=bool(item.get("state_peek", False)),
            state_label=str(item.get("state_label", "")),
            mcp_logs_peek=bool(item.get("mcp_logs_peek", False)),
            expand_mcp_tool=str(item.get("expand_mcp_tool", "")),
            mcp_label=str(item.get("mcp_label", "")),
            direct_label=str(item.get("direct_label", "")),
            approval_version=str(item.get("approval_version", "")),
        )
        for item in raw["turns"]
    ]
    return voice, fallback, rate, outro_vo, turns


VFX_BOOTSTRAP_JS = r"""
() => {
  if (window.__kestVfx) return;

  const style = document.createElement('style');
  style.textContent = `
    .pane-right { flex: 0 0 55% !important; min-width: 0 !important; }
    .workspace.sidebar-collapsed .pane-chat { flex: 1 1 45% !important; min-width: 0 !important; }
    .tab-btn { font-size: 12px !important; padding: 0 8px !important; }
    .tab-divider { margin: 0 3px !important; }
    #chat-log .msg-prose { font-size: 13.5px !important; line-height: 1.46 !important; }
    .deny-banner { font-size: 12px !important; }
    .composer-card textarea { font-size: 13.5px !important; min-height: 52px !important; }
    .ledger-table { font-size: 11.4px !important; table-layout: auto !important; }
    .ledger-table th, .ledger-table td { padding: 6px 5px !important; }
    .mcp-logs-table { font-size: 10.6px !important; }
    .mcp-logs-table th, .mcp-logs-table td { padding: 5px 4px !important; }
    .ledger-detail.is-mcp-log pre { max-height: 410px !important; font-size: 10.4px !important; }
    body.kvfx-hide-sess-col .ledger-table th:nth-child(3),
    body.kvfx-hide-sess-col .ledger-table td:nth-child(3) { display: none !important; }
    #ledger-container { padding-bottom: 24vh !important; }
    .state-card { font-size: 12.5px !important; }
    .guide-step-title { font-size: 14px !important; }
    .guide-step-desc { font-size: 13px !important; }

    #kest-vfx-root {
      position: fixed; inset: 0; width: 100vw; height: 100vh;
      margin: 0; padding: 0; border: 0; background: transparent;
      pointer-events: none; overflow: hidden; z-index: 2147483647;
      font-family: 'DM Sans', system-ui, -apple-system, sans-serif;
    }
    #kest-vfx-root::backdrop { background: transparent; pointer-events: none; }

    .kvfx-scrim {
      position: fixed; background: rgba(18,14,11,0.42); opacity: 0;
      transition: top 280ms cubic-bezier(0.22,1,0.36,1), left 280ms cubic-bezier(0.22,1,0.36,1),
        width 280ms cubic-bezier(0.22,1,0.36,1), height 280ms cubic-bezier(0.22,1,0.36,1), opacity 200ms ease;
    }
    .kvfx-active .kvfx-scrim { opacity: 1; }

    @keyframes kvfxPulse {
      0%, 100% { box-shadow: 0 0 0 4px rgba(194,81,40,0.28), 0 0 24px rgba(255,244,232,0.30); }
      50% { box-shadow: 0 0 0 7px rgba(194,81,40,0.14), 0 0 34px rgba(255,244,232,0.44); }
    }
    .kvfx-ring {
      position: fixed; border: 3.5px solid #c25128; border-radius: 11px; opacity: 0;
      transition: top 280ms cubic-bezier(0.22,1,0.36,1), left 280ms cubic-bezier(0.22,1,0.36,1),
        width 280ms cubic-bezier(0.22,1,0.36,1), height 280ms cubic-bezier(0.22,1,0.36,1), opacity 200ms ease, border-color 200ms ease;
      animation: kvfxPulse 2.1s ease-in-out infinite;
    }
    .kvfx-active .kvfx-ring { opacity: 1; }
    .kvfx-ring.is-teal { border-color: #0f766e; }
    .kvfx-ring.is-crimson { border-color: #b91c1c; }

    .kvfx-badge {
      position: fixed; display: inline-flex; align-items: center; gap: 9px; max-width: 720px;
      padding: 8px 14px; border-radius: 999px; background: rgba(20,17,14,0.95);
      border: 1.5px solid rgba(255,255,255,0.20); color: #fdf9f4;
      font-size: 14px; font-weight: 600; box-shadow: 0 10px 26px rgba(12,9,7,0.42);
      opacity: 0; white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
      transition: top 280ms cubic-bezier(0.22,1,0.36,1), left 280ms cubic-bezier(0.22,1,0.36,1), opacity 200ms ease;
    }
    .kvfx-active .kvfx-badge { opacity: 1; }
    .kvfx-dot { width: 8px; height: 8px; border-radius: 50%; background: #e06c43; flex: 0 0 auto; }
    .kvfx-badge.is-teal .kvfx-dot { background: #2dd4bf; }
    .kvfx-badge.is-crimson .kvfx-dot { background: #f87171; }
    .kvfx-tag { font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 12px; font-weight: 700; color: #f6c4ae; }
    .kvfx-badge.is-teal .kvfx-tag { color: #99f6e4; }
    .kvfx-badge.is-crimson .kvfx-tag { color: #fecaca; }

    .kvfx-chapter {
      position: fixed; left: 14px; bottom: 12px; display: inline-flex; align-items: center; gap: 10px;
      padding: 6px 13px; border-radius: 9px; background: rgba(20,17,14,0.90);
      border: 1px solid rgba(255,255,255,0.16); color: #fdf9f4; font-size: 13px; font-weight: 500;
      box-shadow: 0 8px 20px rgba(0,0,0,0.28); opacity: 0; transition: opacity 220ms ease;
    }
    .kvfx-chapter.is-visible { opacity: 1; }
    .kvfx-chapter-part {
      font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 11px; font-weight: 700;
      text-transform: uppercase; letter-spacing: 0.06em; color: #f3a683;
      padding-right: 9px; border-right: 1px solid rgba(255,255,255,0.20);
    }

    .kvfx-slate-wrap {
      position: fixed; inset: 0; display: flex; align-items: center; justify-content: center;
      background: rgba(16,13,10,0.56); backdrop-filter: blur(5px); opacity: 0; transition: opacity 240ms ease;
    }
    .kvfx-slate-wrap.is-open { opacity: 1; }
    .kvfx-slate {
      width: min(760px, 88vw); padding: 26px 30px; border-radius: 16px; overflow: hidden;
      background: #faf6f0; color: #1f1a16; border: 1px solid #d5cab9; border-left: 7px solid #c25128;
      box-shadow: 0 28px 60px rgba(10,8,6,0.44); display: flex; flex-direction: column; gap: 14px;
      transform: translateY(8px); transition: transform 240ms cubic-bezier(0.22,1,0.36,1);
    }
    .kvfx-slate-wrap.is-open .kvfx-slate { transform: translateY(0); }
    .kvfx-slate.tone-allow { border-left-color: #0f766e; }
    .kvfx-slate.tone-deny { border-left-color: #b91c1c; }
    .kvfx-slate.tone-info { border-left-color: #c25128; }
    .kvfx-slate-top { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
    .kvfx-slate-num {
      font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 13px; font-weight: 700;
      letter-spacing: 0.08em; color: #6f6559; text-transform: uppercase;
    }
    .kvfx-slate-pill {
      font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 12px; font-weight: 700;
      padding: 4px 10px; border-radius: 999px; border: 1px solid #d5cab9; background: #f0e8dc; color: #4f4236;
    }
    .kvfx-slate.tone-allow .kvfx-slate-pill { background: #e6f4f1; border-color: #99d6cb; color: #0f5d57; }
    .kvfx-slate.tone-deny .kvfx-slate-pill { background: #fdecec; border-color: #f3b5b5; color: #991b1b; }
    .kvfx-slate-title { font-family: 'Instrument Serif', Georgia, serif; font-size: 36px; line-height: 1.08; color: #1c1814; margin: 0; }
    .kvfx-slate-prompt {
      padding: 12px 15px; border-radius: 10px; background: #f1ebe2; border: 1px solid #ddd2c2;
      font-size: 15px; line-height: 1.45; color: #29221d;
    }
    .kvfx-slate-prompt-k {
      font-family: 'JetBrains Mono', ui-monospace, monospace; font-size: 11px; font-weight: 700;
      letter-spacing: 0.06em; text-transform: uppercase; color: #7c6f61; display: block; margin-bottom: 3px;
    }
    .kvfx-slate-why { font-size: 15.5px; line-height: 1.46; color: #443b33; margin: 0; }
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
  const slateWrap = document.createElement('div'); slateWrap.className = 'kvfx-slate-wrap';
  const slate = document.createElement('div'); slate.className = 'kvfx-slate';
  const slateTop = document.createElement('div'); slateTop.className = 'kvfx-slate-top';
  const slateNum = document.createElement('span'); slateNum.className = 'kvfx-slate-num';
  const slatePill = document.createElement('span'); slatePill.className = 'kvfx-slate-pill';
  slateTop.append(slateNum, slatePill);
  const slateTitle = document.createElement('h2'); slateTitle.className = 'kvfx-slate-title';
  const slatePromptBox = document.createElement('div'); slatePromptBox.className = 'kvfx-slate-prompt';
  const slatePromptK = document.createElement('span'); slatePromptK.className = 'kvfx-slate-prompt-k';
  const slatePromptText = document.createElement('span');
  slatePromptBox.append(slatePromptK, slatePromptText);
  const slateWhy = document.createElement('p'); slateWhy.className = 'kvfx-slate-why';
  slate.append(slateTop, slateTitle, slatePromptBox, slateWhy);
  slateWrap.appendChild(slate);
  root.append(scrimT, scrimB, scrimL, scrimR, ring, badge, chapter, slateWrap);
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
    ring.classList.toggle('is-crimson', opts.tone === 'crimson');
    ring.style.top = `${y1}px`; ring.style.left = `${x1}px`; ring.style.width = `${w}px`; ring.style.height = `${h}px`;
    badge.classList.toggle('is-teal', opts.tone === 'teal');
    badge.classList.toggle('is-crimson', opts.tone === 'crimson');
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
    if (by > vh - 56) by = Math.max(10, y1 + 12);
    badge.style.left = `${bx}px`; badge.style.top = `${by}px`;
    root.classList.add('kvfx-active');
  }

  window.__kestVfx = {
    promote,
    setChapter(partLabel, titleText) {
      promote(); chPart.textContent = partLabel; chTitle.textContent = titleText; chapter.classList.add('is-visible');
    },
    clear() { root.classList.remove('kvfx-active'); },
    showSlate(cfg) {
      promote(); root.classList.remove('kvfx-active');
      slate.className = `kvfx-slate tone-${cfg.tone || 'info'}`;
      slateNum.textContent = cfg.num || ''; slatePill.textContent = cfg.badge || '';
      slateTitle.textContent = cfg.title || '';
      if (cfg.prompt) {
        slatePromptBox.style.display = ''; slatePromptK.textContent = cfg.promptLabel || 'We Will Enter';
        slatePromptText.textContent = cfg.prompt;
      } else {
        slatePromptBox.style.display = 'none';
      }
      slateWhy.textContent = cfg.why || '';
      slateWrap.classList.add('is-open');
    },
    hideSlate() { slateWrap.classList.remove('is-open'); },
    focusSelectors(selectors, opts = {}) {
      promote();
      const els = [];
      for (const s of selectors) document.querySelectorAll(s).forEach(el => els.push(el));
      const rect = unionRect(els.map(e => e.getBoundingClientRect()));
      if (!rect) return false;
      applyBox(rect, opts);
      return true;
    },
    focusLastAssistantMsg(opts = {}) {
      promote();
      const msgs = document.querySelectorAll('#chat-log .msg-turn.assistant, #chat-log .msg-turn');
      const target = msgs.length ? msgs[msgs.length - 1] : null;
      if (!target) return false;
      target.scrollIntoView({ behavior: 'auto', block: 'end' });
      const rect = unionRect([target.getBoundingClientRect()]);
      if (!rect) return false;
      applyBox(rect, opts);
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


async def synth_clip(
    clip_id: str,
    text: str,
    audio_dir: Path,
    voice: str,
    fallback_voice: str,
    rate: str,
    refresh_tts: bool,
) -> tuple[Path, float]:
    audio_dir.mkdir(parents=True, exist_ok=True)
    mp3 = audio_dir / f"{clip_id}.mp3"
    if not refresh_tts and mp3.exists() and mp3.stat().st_size > 1024:
        dur = ffprobe_duration(mp3)
        print(f"  [tts] {clip_id}: {dur:.2f}s (cached)")
        return mp3, dur
    last_exc: Exception | None = None
    for attempt in range(1, 9):
        voice_try = voice if attempt <= 6 else fallback_voice
        try:
            comm = edge_tts.Communicate(text, voice_try, rate=rate)
            await comm.save(str(mp3))
            if not mp3.exists() or mp3.stat().st_size < 1024:
                raise RuntimeError("Empty MP3")
            last_exc = None
            break
        except Exception as exc:  # noqa: BLE001 - retry transient edge-tts websocket/HTTP errors
            last_exc = exc
            print(f"  [tts retry {attempt}/8 ({voice_try})] {clip_id}: {type(exc).__name__}")
            if mp3.exists():
                mp3.unlink()
            await asyncio.sleep(min(8.0, 1.5 * attempt))
    if last_exc is not None:
        raise last_exc
    dur = ffprobe_duration(mp3)
    print(f"  [tts] {clip_id}: {dur:.2f}s")
    await asyncio.sleep(0.9)
    return mp3, dur


async def synth_all(
    turns: list[Turn],
    outro_vo: str,
    audio_dir: Path,
    voice: str,
    fallback_voice: str,
    rate: str,
    refresh_tts: bool,
) -> dict[str, tuple[Path, float, str]]:
    out: dict[str, tuple[Path, float, str]] = {}
    for t in turns:
        if t.expect_vo:
            cid = f"{t.id}_expect"
            p, d = await synth_clip(cid, t.expect_vo, audio_dir, voice, fallback_voice, rate, refresh_tts)
            out[cid] = (p, d, t.expect_vo)
        if t.explain_vo:
            cid = f"{t.id}_explain"
            p, d = await synth_clip(cid, t.explain_vo, audio_dir, voice, fallback_voice, rate, refresh_tts)
            out[cid] = (p, d, t.explain_vo)
    if outro_vo:
        p, d = await synth_clip("d19_outro", outro_vo, audio_dir, voice, fallback_voice, rate, refresh_tts)
        out["d19_outro"] = (p, d, outro_vo)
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


def write_srt(out_srt: Path, timings: list[tuple[str, float, float, str]]) -> None:
    lines: list[str] = []
    idx = 1
    for _cid, start, end, text in timings:
        chunks = split_mobile_cues(text, max_chars=64)
        total_chars = max(1, sum(len(c) for c in chunks))
        dur = max(0.4, end - start)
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


def wait_until(page: Page, t0: float, target: float) -> None:
    while (time.monotonic() - t0) < target:
        page.wait_for_timeout(40)


def wait_idle_after_turn(page: Page, prev_msg_count: int, timeout_ms: int = 35000) -> None:
    page.wait_for_timeout(200)
    page.wait_for_function(
        """(prev) => {
            const send = document.getElementById('send-btn');
            const msgs = document.querySelectorAll('#chat-log .msg-turn');
            return msgs.length >= prev + 1 && send && !send.disabled && !document.querySelector('.pending-row');
        }""",
        arg=prev_msg_count,
        timeout=timeout_ms,
    )
    page.wait_for_timeout(280)


def type_prompt_smooth(page: Page, text: str, max_ms: int = 2200) -> None:
    inp = page.locator("#prompt-input")
    inp.click()
    inp.fill("")
    delay = max(10, min(32, int(max_ms / max(1, len(text)))))
    page.keyboard.type(text, delay=delay)
    page.wait_for_timeout(160)


def record_demo(
    url: str,
    turns: list[Turn],
    audio_map: dict[str, tuple[Path, float, str]],
    tmp_dir: Path,
    chrome_path: str | None,
) -> tuple[Path, list[tuple[str, float, float, str]], list[dict[str, Any]]]:
    if tmp_dir.exists():
        shutil.rmtree(tmp_dir)
    tmp_dir.mkdir(parents=True, exist_ok=True)
    prompt_map = {t.display_prompt: t.backend_prompt for t in turns if t.backend_prompt and t.display_prompt}
    timings: list[tuple[str, float, float, str]] = []
    chapters: list[dict[str, Any]] = []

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

        # Route outgoing POST /api/conversations/*/chat strictly so typed English stays clean
        # in the UI while kest-mock-v1 receives its exact routing marker.
        def rewrite_mock_prompt(route: Route) -> None:
            req = route.request
            if req.method == "POST" and req.post_data:
                try:
                    data = json.loads(req.post_data)
                    raw = (data.get("prompt") or "").strip()
                    if raw in prompt_map:
                        data["display_content"] = raw
                        data["prompt"] = prompt_map[raw]
                        route.continue_(post_data=json.dumps(data))
                        return
                except (json.JSONDecodeError, ValueError, TypeError):
                    route.continue_()
                    return
            route.continue_()

        page.route("**/api/conversations/*/chat", rewrite_mock_prompt)
        t0 = time.monotonic()

        def play_clip(cid: str) -> float:
            start = time.monotonic() - t0
            _p, dur, txt = audio_map[cid]
            print(f"  [P2 rec] {cid} @ {start:.2f}s (audio {dur:.2f}s)")
            timings.append((cid, start, start + dur, txt))
            return start

        def finish_clip(cid: str, start: float, pad: float = 0.45) -> None:
            wait_until(page, t0, start + audio_map[cid][1] + pad)

        def show_slate(t: Turn) -> None:
            prompt_lbl = "Action Control" if t.kind in ("direct", "replay") else "We Will Enter"
            page.evaluate(
                "cfg => window.__kestVfx?.showSlate(cfg)",
                {
                    "num": t.num,
                    "title": t.title,
                    "badge": t.expected_badge,
                    "tone": t.tone,
                    "prompt": t.display_prompt,
                    "promptLabel": prompt_lbl,
                    "why": t.why_line,
                },
            )

        def hide_slate() -> None:
            page.evaluate("() => window.__kestVfx?.hideSlate()")

        def set_ch(part: str, title: str) -> None:
            page.evaluate("([a, b]) => window.__kestVfx?.setChapter(a, b)", [part, title])

        def vfx_clear() -> None:
            page.evaluate("() => window.__kestVfx?.clear()")

        def vfx_focus(sels: list[str], **opts: Any) -> None:
            page.evaluate("([s, o]) => window.__kestVfx?.focusSelectors(s, o)", [sels, opts])

        def vfx_last_msg(**opts: Any) -> None:
            page.evaluate("o => window.__kestVfx?.focusLastAssistantMsg(o)", opts)

        def ensure_ledger_diff_on() -> None:
            page.click(".tab-btn[data-tab='ledgers']")
            page.click("#scope-conv-btn")
            page.evaluate("() => document.body.classList.add('kvfx-hide-sess-col')")
            chk = page.locator("#diff-only-toggle")
            if not chk.is_checked():
                chk.check()
            page.wait_for_timeout(120)

        page.goto(url, wait_until="networkidle")
        page.wait_for_selector("#new-conv-btn")
        page.click("#new-conv-btn")
        page.wait_for_selector("#start-demo-btn")
        page.evaluate(
            "() => { const m = document.querySelector('meta[name=\"color-scheme\"]'); if (m) m.content = 'light'; }"
        )
        page.evaluate(VFX_BOOTSTRAP_JS)
        page.wait_for_timeout(300)

        # D00: Intro & Setup
        t0_turn = turns[0]
        set_ch("Part 2 · Live Demo", "Setup · Diff-Only Ledger & Mock Adapter")
        page.click("#sidebar-toggle")
        page.wait_for_timeout(250)
        ensure_ledger_diff_on()
        page.select_option("#model-select", "mock")
        s = play_clip("d00_intro_expect")
        chapters.append({"id": t0_turn.id, "start": round(s, 2), "title": t0_turn.title})
        vfx_focus(
            ["#scope-conv-btn", "#diff-only-toggle", ".toolbar-check"],
            tag="LEDGER VIEW",
            label="This Chat + Diff Only = Only New Rows Per Turn",
            tone="teal",
            badgePos="below",
            pad=5,
        )
        wait_until(page, t0, s + 9.0)
        vfx_focus(
            ["#model-select"],
            tag="MOCK ADAPTER",
            label="Deterministic LLM · Real Policies, MCP & Postgres",
            tone="teal",
            badgePos="above",
            badgeAlign="right",
            pad=5,
        )
        wait_until(page, t0, s + 16.5)
        vfx_clear()
        show_slate(t0_turn)
        finish_clip("d00_intro_expect", s, pad=0.55)
        hide_slate()
        page.wait_for_timeout(250)

        # D01–D15: 4-beat multi-turn walkthrough
        for t in turns[1:-1]:
            set_ch("Part 2 · Live Demo", f"Turn {t.num} · {t.title}")
            ensure_ledger_diff_on()

            s_exp = play_clip(f"{t.id}_expect")
            chapters.append({"id": t.id, "start": round(s_exp, 2), "title": f"{t.num} · {t.title}"})
            exp_dur = audio_map[f"{t.id}_expect"][1]
            show_slate(t)
            slate_hold = min(max(3.6, exp_dur * 0.56), max(3.6, exp_dur - 3.0))
            wait_until(page, t0, s_exp + slate_hold)
            hide_slate()
            page.wait_for_timeout(220)

            prev_count = page.locator("#chat-log .msg-turn").count()
            if t.kind == "prompt":
                vfx_focus(
                    ["#chat-form"],
                    tag=f"TURN {t.num}",
                    label="Typing User Message…",
                    tone="teal" if t.tone == "allow" else "crimson",
                    badgePos="above",
                    dim=False,
                    pad=4,
                )
                type_prompt_smooth(page, t.display_prompt, max_ms=2200)
                vfx_focus(
                    ["#chat-form"],
                    tag="READY TO SEND",
                    label=t.expected_badge,
                    tone="teal" if t.tone == "allow" else "crimson",
                    badgePos="above",
                    badgeAlign="right",
                    dim=False,
                    pad=4,
                )
                finish_clip(f"{t.id}_expect", s_exp, pad=0.35)
                vfx_clear()
                page.click("#send-btn")
                wait_idle_after_turn(page, prev_count)
            elif t.kind == "direct":
                page.click("#actions-toggle-btn")
                page.wait_for_selector("#actions-popover:not([hidden])")
                vfx_focus(
                    ["#actions-popover"],
                    tag=f"TURN {t.num}",
                    label=f"Kernel Probe: {t.direct_label}",
                    tone="crimson",
                    badgePos="above",
                    dim=False,
                    pad=4,
                )
                finish_clip(f"{t.id}_expect", s_exp, pad=0.35)
                vfx_clear()
                page.locator("#actions-popover-list .popover-item", has_text=t.direct_label).first.click()
                wait_idle_after_turn(page, prev_count)
            elif t.kind == "approval":
                page.click("#approval-toggle-btn")
                page.wait_for_selector("#approval-popover:not([hidden])")
                btn_id = "#mint-v1-btn" if t.approval_version == "1.0" else "#mint-v2-btn"
                vfx_focus(
                    [btn_id],
                    tag=f"APPROVAL v{t.approval_version}",
                    label="Mint Receipt Bound to This Session",
                    tone="teal" if t.approval_version == "2.0" else "crimson",
                    badgePos="above",
                    pad=5,
                )
                page.wait_for_timeout(450)
                page.click(btn_id)
                page.wait_for_function("() => { const s = document.getElementById('send-btn'); return s && !s.disabled; }", timeout=15000)
                page.wait_for_timeout(350)
                page.click("#approval-toggle-btn")
                page.wait_for_timeout(160)
                type_prompt_smooth(page, t.display_prompt, max_ms=1700)
                vfx_focus(
                    ["#chat-form"],
                    tag="READY TO SEND",
                    label=t.expected_badge,
                    tone="teal" if t.tone == "allow" else "crimson",
                    badgePos="above",
                    badgeAlign="right",
                    dim=False,
                    pad=4,
                )
                finish_clip(f"{t.id}_expect", s_exp, pad=0.35)
                vfx_clear()
                page.click("#send-btn")
                wait_idle_after_turn(page, prev_count)
            elif t.kind == "replay":
                page.click("#approval-toggle-btn")
                page.wait_for_selector("#approval-popover:not([hidden])")
                vfx_focus(
                    ["#replay-btn"],
                    tag="REPLAY",
                    label="Resend Spent v2.0 Approval Receipt",
                    tone="crimson",
                    badgePos="above",
                    pad=5,
                )
                finish_clip(f"{t.id}_expect", s_exp, pad=0.35)
                vfx_clear()
                page.click("#replay-btn")
                wait_idle_after_turn(page, prev_count)

            # Fail-fast guardrail against silent prompt-routing mismatches or empty diffs.
            last_txt = (page.locator("#chat-log .msg-turn").last.inner_text() or "").strip()
            diff_rows = page.locator("#ledger-container .ledger-table tbody tr").count()
            if last_txt.endswith("\nDone.") or last_txt == "Done.":
                raise RuntimeError(f"Mock LLM returned fallback 'Done.' on {t.id} — check /chat route rewrite!")
            if diff_rows < 1:
                raise RuntimeError(f"Expected >= 1 diff-only ledger row after {t.id}, got {diff_rows}")

            s_expl = play_clip(f"{t.id}_explain")
            expl_dur = audio_map[f"{t.id}_explain"][1]
            vfx_last_msg(
                tag=f"RESULT · {t.num}",
                label=t.expected_badge,
                tone="teal" if t.tone == "allow" else "crimson",
                badgePos="above",
                dim=False,
                pad=4,
            )
            if t.mcp_logs_peek and t.state_peek:
                wait_until(page, t0, s_expl + expl_dur * 0.24)
                vfx_focus(
                    ["#ledger-container"],
                    tag="LEDGER DIFF",
                    label=f"{t.expected_badge} · Caller Partition Only",
                    tone="teal" if t.tone == "allow" else "crimson",
                    badgePos="below",
                    dim=False,
                    pad=4,
                )
                wait_until(page, t0, s_expl + expl_dur * 0.45)
                page.click(".tab-btn[data-tab='mcp-logs']")
                page.wait_for_timeout(180)
                if t.expand_mcp_tool:
                    row = page.locator("#tab-mcp-logs .ledger-row", has_text=t.expand_mcp_tool).last
                    if row.count() > 0:
                        row.click()
                        page.wait_for_timeout(180)
                vfx_focus(
                    ["#tab-mcp-logs"],
                    tag="MCP LOGS",
                    label=t.mcp_label or "Sanitized Receipt Metadata",
                    tone="teal",
                    badgePos="below",
                    dim=False,
                    pad=3,
                )
                wait_until(page, t0, s_expl + expl_dur * 0.78)
                page.click(".tab-btn[data-tab='taints']")
                page.wait_for_timeout(200)
                vfx_focus(
                    ["#tab-taints"],
                    tag="STATE",
                    label=t.state_label,
                    tone="teal" if t.tone == "allow" else "crimson",
                    badgePos="below",
                    dim=False,
                    pad=3,
                )
            elif t.mcp_logs_peek:
                wait_until(page, t0, s_expl + expl_dur * 0.26)
                vfx_focus(
                    ["#ledger-container"],
                    tag="LEDGER DIFF",
                    label=f"{t.expected_badge} · New Rows Committed",
                    tone="teal" if t.tone == "allow" else "crimson",
                    badgePos="below",
                    dim=False,
                    pad=4,
                )
                wait_until(page, t0, s_expl + expl_dur * 0.50)
                page.click(".tab-btn[data-tab='mcp-logs']")
                page.wait_for_timeout(180)
                if t.expand_mcp_tool:
                    row = page.locator("#tab-mcp-logs .ledger-row", has_text=t.expand_mcp_tool).last
                    if row.count() > 0:
                        row.click()
                        page.wait_for_timeout(180)
                        det = page.locator("#tab-mcp-logs .ledger-detail pre").last
                        if det.count() > 0:
                            det.scroll_into_view_if_needed()
                vfx_focus(
                    ["#tab-mcp-logs"],
                    tag="MCP LOGS",
                    label=t.mcp_label or "Sanitized Receipt Metadata",
                    tone="teal",
                    badgePos="below",
                    dim=False,
                    pad=3,
                )
            else:
                wait_until(page, t0, s_expl + min(3.2, expl_dur * 0.34))
                vfx_focus(
                    ["#ledger-container"],
                    tag="LEDGER DIFF",
                    label=f"{t.expected_badge} · New Rows Committed to Postgres",
                    tone="teal" if t.tone == "allow" else "crimson",
                    badgePos="below",
                    dim=False,
                    pad=4,
                )
                if t.state_peek:
                    wait_until(page, t0, s_expl + expl_dur * 0.60)
                    page.click(".tab-btn[data-tab='taints']")
                    page.wait_for_timeout(200)
                    vfx_focus(
                        ["#tab-taints"],
                        tag="STATE",
                        label=t.state_label,
                        tone="teal" if t.tone == "allow" else "crimson",
                        badgePos="below",
                        dim=False,
                        pad=3,
                    )
            finish_clip(f"{t.id}_explain", s_expl, pad=0.55)
            vfx_clear()

        # D18: Audit proof + All Partitions + signed JWS claims
        t18 = turns[-1]
        set_ch("Part 2 · Live Demo", "Turn 18/18 · Merkle Audit & Full Signed Ledger")
        s_exp = play_clip(f"{t18.id}_expect")
        chapters.append({"id": t18.id, "start": round(s_exp, 2), "title": t18.title})
        show_slate(t18)
        wait_until(page, t0, s_exp + 4.4)
        hide_slate()
        vfx_focus(
            ["#verify-all-btn"],
            tag="VERIFY",
            label="Read-Only Verifier Role Against Postgres",
            tone="teal",
            badgePos="below",
            badgeAlign="right",
            pad=5,
        )
        finish_clip(f"{t18.id}_expect", s_exp, pad=0.35)
        vfx_clear()
        page.click("#verify-all-btn")
        page.wait_for_function("() => (document.body.textContent || '').includes('MERKLE VERIFIED')", timeout=25000)
        page.wait_for_timeout(250)
        page.click(".tab-btn[data-tab='audit']")
        page.wait_for_timeout(200)
        exp_btn = page.locator("#tab-audit button", has_text="Explain Session")
        if exp_btn.count() > 0 and exp_btn.first.is_visible():
            exp_btn.first.click()
            page.wait_for_timeout(450)

        s_expl = play_clip(f"{t18.id}_explain")
        vfx_focus(["#tab-audit"], tag="MERKLE VERIFIED", label="Zero Failures · compliance-writer + mcp-durable Witnessed", tone="teal", badgePos="below", dim=False, pad=3)
        wait_until(page, t0, s_expl + 7.2)
        page.click(".tab-btn[data-tab='ledgers']")
        chk = page.locator("#diff-only-toggle")
        if chk.is_checked():
            chk.uncheck()
        page.evaluate("() => document.body.classList.remove('kvfx-hide-sess-col')")
        page.click("#scope-all-btn")
        page.wait_for_selector(".ledger-table tbody tr")
        vfx_focus(["#scope-all-btn", "#ledger-container"], tag="ALL PARTITIONS", label="Current Rows Highlighted · mcp-ro Absent", tone="teal", badgePos="below", dim=False, pad=3)
        wait_until(page, t0, s_expl + 12.2)
        deny_row = page.locator(".ledger-row", has_text="POST_RESPONSE_ZONE_VIOLATION").last
        if deny_row.count() > 0:
            deny_row.scroll_into_view_if_needed()
            deny_row.click()
            page.wait_for_timeout(280)
            page.locator("#ledger-container pre").first.scroll_into_view_if_needed()
        vfx_focus(["#ledger-container pre"], tag="SIGNED JWS", label="Cryptographic Claims for POST_RESPONSE_ZONE_VIOLATION", tone="crimson", badgePos="above", dim=False, pad=3)
        finish_clip(f"{t18.id}_explain", s_expl, pad=0.6)

        if "d19_outro" in audio_map:
            vfx_clear()
            set_ch("Part 2 · Live Demo", "7-Step Deep Agents + MCP Integration Guide")
            page.click(".tab-btn[data-tab='guide']")
            page.wait_for_selector("#tab-guide .guide-step")
            s_out = play_clip("d19_outro")
            chapters.append({"id": "d19_outro", "start": round(s_out, 2), "title": "Deep Agents & MCP Integration Guide"})
            vfx_focus([".tab-btn[data-tab='guide']"], tag="GUIDE TAB", label="7-Step Quickstart · Steps 05–06 Cover MCP v2.3", tone="teal", badgePos="below", badgeAlign="right", pad=4)
            wait_until(page, t0, s_out + 4.8)
            step5 = page.locator("#tab-guide .guide-step", has_text="Wrap stateless & durable MCP servers")
            if step5.count() > 0:
                step5.first.scroll_into_view_if_needed()
            vfx_focus(["#tab-guide"], tag="STEPS 05–06", label="StatelessMcpVerifier + KestRuntime + KestMcpClient", tone="teal", badgePos="below", dim=False, pad=3)
            wait_until(page, t0, s_out + 11.0)
            vfx_clear()
            finish_clip("d19_outro", s_out, pad=1.3)

        raw_video_path = Path(page.video.path()) if page.video else None
        ctx.close()
        browser.close()

    if raw_video_path is None or not raw_video_path.exists():
        raise RuntimeError("Playwright failed to save raw video")
    return raw_video_path, timings, chapters


def mux_mp4(
    raw_webm: Path,
    audio_map: dict[str, tuple[Path, float, str]],
    timings: list[tuple[str, float, float, str]],
    out_mp4: Path,
    out_srt: Path,
) -> None:
    write_srt(out_srt, timings)
    ffmpeg = _require_bin("ffmpeg")
    cmd = [ffmpeg, "-y", "-loglevel", "warning", "-i", str(raw_webm)]
    for cid, _st, _en, _txt in timings:
        cmd.extend(["-i", str(audio_map[cid][0])])
    cmd.extend(["-i", str(out_srt)])

    filter_parts: list[str] = []
    mix_labels: list[str] = []
    for idx, (_cid, start, _en, _txt) in enumerate(timings, 1):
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


def extract_checks(out_mp4: Path, checks_dir: Path, chapters: list[dict[str, Any]]) -> None:
    checks_dir.mkdir(parents=True, exist_ok=True)
    ch = {c["id"]: c["start"] for c in chapters}
    dur = ffprobe_duration(out_mp4)
    picks = [
        ("01_slate_mcp_stateless", ch["d05_mcp_stateless"] + 2.0),
        ("02_mcp_logs_stateless", ch["d05_mcp_stateless"] + 28.0),
        ("03_mcp_logs_durable", ch["d06_mcp_durable"] + 31.0),
        ("04_mcp_logs_all3", ch["d07_web_search"] + 24.0),
        ("05_ledger_diff_forbid", ch["d13_forbid_web"] + 21.0),
        ("06_locked_state", ch["d16_crm_all_leak"] + 28.5),
        ("07_audit_jws", ch["d18_audit_ledger"] + 30.0),
        ("08_guide_mcp_outro", ch["d19_outro"] + 8.0),
    ]
    ffmpeg = _require_bin("ffmpeg")
    for name, ts in picks:
        t = max(0.5, min(dur - 0.5, ts))
        subprocess.run(
            [ffmpeg, "-y", "-loglevel", "error", "-ss", f"{t:.2f}", "-i", str(out_mp4), "-frames:v", "1", str(checks_dir / f"{name}.png")],
            check=True,
        )


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Build Part 2 (Interactive 18-Turn Demo incl. MCP v2.3) video (1280x720 16:9).")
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
    out_mp4 = out_dir / "kest_v2_3_part2_demo.mp4"
    out_srt = out_dir / "kest_v2_3_part2_demo.srt"
    audio_dir = out_dir / "cache" / "audio_part2_v23"
    raw_dir = out_dir / "cache" / "raw_part2_v23"
    checks_dir = out_dir / "checks_v23"

    voice, fallback, rate, outro_vo, turns = load_prompt_config(args.prompts.resolve())
    wait_server(args.url)
    print(f"1/3 Synthesizing paired expect/explain clips ({voice})...")
    audio_map = asyncio.run(synth_all(turns, outro_vo, audio_dir, voice, fallback, rate, args.refresh_tts))
    total_narr = sum(d for _p, d, _t in audio_map.values())
    print(f"    {len(audio_map)} clips, {total_narr:.2f}s ({total_narr / 60:.2f} min)")

    print(f"2/3 Recording {len(turns) - 1}-turn interactive demo with scenario slates, MCP Logs & diff-only ledger...")
    raw_webm, timings, chapters = record_demo(args.url, turns, audio_map, raw_dir, args.chrome)

    print(f"3/3 Muxing {out_mp4.name}...")
    mux_mp4(raw_webm, audio_map, timings, out_mp4, out_srt)
    if not args.skip_checks:
        extract_checks(out_mp4, checks_dir, chapters)

    dur = ffprobe_duration(out_mp4)
    print(
        json.dumps(
            {
                "output_mp4": str(out_mp4),
                "output_srt": str(out_srt),
                "duration_sec": round(dur, 2),
                "narration_sec": round(total_narr, 2),
                "size_mb": round(out_mp4.stat().st_size / (1024 * 1024), 2),
                "clips": len(timings),
                "chapters": chapters,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
