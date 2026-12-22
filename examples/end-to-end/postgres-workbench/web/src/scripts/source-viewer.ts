/* Syntax-highlighted, XSS-safe DOM tokenizers for manifest.json and policy.cedar */

export type SourceLang = 'json' | 'cedar' | 'python' | 'shell';

function tok(cls: string, text: string): HTMLSpanElement {
  const span = document.createElement('span');
  span.className = `hl-${cls}`;
  span.textContent = text;
  return span;
}

const JSON_TOKEN_RE =
  /("(?:\\.|[^"\\])*")(\s*:)?|\b(true|false|null)\b|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|[{}\[\],:]/g;

export function highlightJsonLine(parent: HTMLElement, line: string): void {
  let last = 0;
  for (const m of line.matchAll(JSON_TOKEN_RE)) {
    const idx = m.index ?? 0;
    if (idx > last) {
      parent.appendChild(document.createTextNode(line.slice(last, idx)));
    }
    const whole = m[0];
    if (m[1] !== undefined) {
      if (m[2] !== undefined) {
        parent.appendChild(tok('key', m[1]));
        parent.appendChild(tok('punct', m[2]));
      } else {
        parent.appendChild(tok('str', m[1]));
      }
    } else if (m[3] !== undefined) {
      parent.appendChild(tok('bool', m[3]));
    } else if (/^[{}\[\],:]$/.test(whole)) {
      parent.appendChild(tok('punct', whole));
    } else {
      parent.appendChild(tok('num', whole));
    }
    last = idx + whole.length;
  }
  if (last < line.length) {
    parent.appendChild(document.createTextNode(line.slice(last)));
  }
}

const CEDAR_TOKEN_RE =
  /(\/\/.*$)|(@[a-zA-Z_][a-zA-Z0-9_]*)|("(?:\\.|[^"\\])*")|(\b(?:[A-Z][a-zA-Z0-9_]*::)+)|(\.[a-zA-Z_][a-zA-Z0-9_]*(?=\s*\())|(\b(?:permit|forbid)\b)|(\b(?:when|unless|in|like|has|is|if|then|else|true|false)\b)|(\b(?:principal|action|resource|context)\b)|(-?\d+(?:\.\d+)?)|(==|!=|<=|>=|&&|\|\||::|[!<>()\[\]{};,.])/g;

export function highlightCedarLine(parent: HTMLElement, line: string): void {
  let last = 0;
  for (const m of line.matchAll(CEDAR_TOKEN_RE)) {
    const idx = m.index ?? 0;
    if (idx > last) {
      parent.appendChild(document.createTextNode(line.slice(last, idx)));
    }
    const whole = m[0];
    if (m[1] !== undefined) {
      parent.appendChild(tok('comment', m[1]));
    } else if (m[2] !== undefined) {
      parent.appendChild(tok('attr', m[2]));
    } else if (m[3] !== undefined) {
      parent.appendChild(tok('str', m[3]));
    } else if (m[4] !== undefined) {
      parent.appendChild(tok('ns', m[4]));
    } else if (m[5] !== undefined) {
      parent.appendChild(tok('punct', '.'));
      parent.appendChild(tok('fn', m[5].slice(1)));
    } else if (m[6] !== undefined) {
      parent.appendChild(tok(m[6] === 'forbid' ? 'forbid' : 'permit', m[6]));
    } else if (m[7] !== undefined) {
      parent.appendChild(tok('kw', m[7]));
    } else if (m[8] !== undefined) {
      parent.appendChild(tok('var', m[8]));
    } else if (m[9] !== undefined) {
      parent.appendChild(tok('num', m[9]));
    } else {
      parent.appendChild(tok('punct', whole));
    }
    last = idx + whole.length;
  }
  if (last < line.length) {
    parent.appendChild(document.createTextNode(line.slice(last)));
  }
}

export interface HighlightRange {
  startLine: number;
  endLine: number;
}

export function findJsonBlockRange(source: string, keyName: string): HighlightRange | null {
  const lines = source.replace(/\r\n/g, '\n').split('\n');
  const escaped = keyName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const keyRe = new RegExp(`^\\s*"${escaped}"\\s*:`);
  const startIdx = lines.findIndex((line) => keyRe.test(line));
  if (startIdx < 0) return null;

  let depth = 0;
  let seenOpen = false;
  for (let i = startIdx; i < lines.length; i += 1) {
    const line = lines[i];
    // Track braces/brackets outside JSON strings so nested blocks close cleanly.
    let inStr = false;
    let esc = false;
    for (let c = 0; c < line.length; c += 1) {
      const ch = line[c];
      if (esc) {
        esc = false;
        continue;
      }
      if (ch === '\\' && inStr) {
        esc = true;
        continue;
      }
      if (ch === '"') {
        inStr = !inStr;
        continue;
      }
      if (inStr) continue;
      if (ch === '{' || ch === '[') {
        depth += 1;
        seenOpen = true;
      } else if (ch === '}' || ch === ']') {
        depth -= 1;
      }
    }
    if (seenOpen && depth <= 0) {
      return { startLine: startIdx + 1, endLine: i + 1 };
    }
    if (!seenOpen && i === startIdx) {
      return { startLine: startIdx + 1, endLine: startIdx + 1 };
    }
  }
  return { startLine: startIdx + 1, endLine: lines.length };
}

export function findCedarRuleRange(source: string, ruleId: string): HighlightRange | null {
  const lines = source.replace(/\r\n/g, '\n').split('\n');
  const needle = `@id("${ruleId}")`;
  const idx = lines.findIndex((line) => line.includes(needle));
  if (idx < 0) return null;

  let startIdx = idx;
  while (startIdx > 0 && lines[startIdx - 1].trimStart().startsWith('//')) {
    startIdx -= 1;
  }
  let endIdx = idx;
  while (endIdx < lines.length && !lines[endIdx].trimEnd().endsWith(';')) {
    endIdx += 1;
  }
  return {
    startLine: startIdx + 1,
    endLine: Math.min(lines.length, endIdx + 1),
  };
}

const PYTHON_TOKEN_RE =
  /(#.*$)|(@[a-zA-Z_][a-zA-Z0-9_.]*)|("""[\s\S]*?"""|'''[\s\S]*?'''|f?"(?:\\.|[^"\\])*"|f?'(?:\\.|[^'\\])*')|(\b(?:from|import|as|async|await|def|class|return|try|except|with|if|elif|else|for|in|not|and|or|is|pass|raise|finally|True|False|None)\b)|(\b[A-Z][a-zA-Z0-9_]*\b)|(\b[a-zA-Z_][a-zA-Z0-9_]*(?=\s*\())|(-?\d+(?:_\d+)*(?:\.\d+)?)|([=+\-*/<>!:.,()\[\]{}])/g;

export function highlightPythonLine(parent: HTMLElement, line: string): void {
  let last = 0;
  for (const m of line.matchAll(PYTHON_TOKEN_RE)) {
    const idx = m.index ?? 0;
    if (idx > last) {
      parent.appendChild(document.createTextNode(line.slice(last, idx)));
    }
    const whole = m[0];
    if (m[1] !== undefined) {
      parent.appendChild(tok('comment', m[1]));
    } else if (m[2] !== undefined) {
      parent.appendChild(tok('attr', m[2]));
    } else if (m[3] !== undefined) {
      parent.appendChild(tok('str', m[3]));
    } else if (m[4] !== undefined) {
      const isBool = whole === 'True' || whole === 'False' || whole === 'None';
      parent.appendChild(tok(isBool ? 'bool' : 'kw', whole));
    } else if (m[5] !== undefined) {
      parent.appendChild(tok('ns', whole));
    } else if (m[6] !== undefined) {
      parent.appendChild(tok('fn', whole));
    } else if (m[7] !== undefined) {
      parent.appendChild(tok('num', whole));
    } else {
      parent.appendChild(tok('punct', whole));
    }
    last = idx + whole.length;
  }
  if (last < line.length) {
    parent.appendChild(document.createTextNode(line.slice(last)));
  }
}

const SHELL_TOKEN_RE =
  /(#.*$)|("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')|(\$[a-zA-Z_][a-zA-Z0-9_]*|\$\{[^}]+\})|(--?[a-zA-Z0-9_-]+)|(\b(?:proto|run|moon|uv|python|kest|docker|cd|export)\b)/g;

export function highlightShellLine(parent: HTMLElement, line: string): void {
  let last = 0;
  for (const m of line.matchAll(SHELL_TOKEN_RE)) {
    const idx = m.index ?? 0;
    if (idx > last) {
      parent.appendChild(document.createTextNode(line.slice(last, idx)));
    }
    const whole = m[0];
    if (m[1] !== undefined) {
      parent.appendChild(tok('comment', m[1]));
    } else if (m[2] !== undefined) {
      parent.appendChild(tok('str', m[2]));
    } else if (m[3] !== undefined) {
      parent.appendChild(tok('var', m[3]));
    } else if (m[4] !== undefined) {
      parent.appendChild(tok('attr', m[4]));
    } else {
      parent.appendChild(tok('kw', whole));
    }
    last = idx + whole.length;
  }
  if (last < line.length) {
    parent.appendChild(document.createTextNode(line.slice(last)));
  }
}

function highlightLineByLang(parent: HTMLElement, line: string, lang: SourceLang): void {
  if (line.length === 0) {
    parent.textContent = ' ';
  } else if (lang === 'json') {
    highlightJsonLine(parent, line);
  } else if (lang === 'cedar') {
    highlightCedarLine(parent, line);
  } else if (lang === 'python') {
    highlightPythonLine(parent, line);
  } else {
    highlightShellLine(parent, line);
  }
}

export function buildHighlightedCodeView(
  source: string,
  lang: SourceLang,
  highlight?: HighlightRange | null,
): { root: HTMLElement; lineCount: number; focusEl: HTMLElement | null } {
  const root = document.createElement('div');
  root.className = 'code-viewer';
  root.setAttribute('data-lang', lang);

  const lines = source.replace(/\r\n/g, '\n').split('\n');
  let focusEl: HTMLElement | null = null;

  for (let i = 0; i < lines.length; i += 1) {
    const lineNo = i + 1;
    const isHl = Boolean(highlight && lineNo >= highlight.startLine && lineNo <= highlight.endLine);
    const row = document.createElement('div');
    row.className = isHl ? 'code-line is-highlighted' : 'code-line';
    row.dataset.line = String(lineNo);

    const gutter = document.createElement('span');
    gutter.className = 'code-gutter';
    gutter.setAttribute('aria-hidden', 'true');
    gutter.textContent = String(lineNo);

    const code = document.createElement('span');
    code.className = 'code-text';
    highlightLineByLang(code, lines[i], lang);

    row.appendChild(gutter);
    row.appendChild(code);
    root.appendChild(row);
    if (isHl && !focusEl) focusEl = row;
  }

  return { root, lineCount: lines.length, focusEl };
}

export function buildMiniCodePreview(source: string, lang: SourceLang): HTMLElement {
  const pre = document.createElement('pre');
  pre.className = 'hover-code-preview';
  const lines = source.replace(/\r\n/g, '\n').split('\n');
  lines.forEach((line, idx) => {
    if (idx > 0) pre.appendChild(document.createTextNode('\n'));
    const span = document.createElement('span');
    highlightLineByLang(span, line, lang);
    pre.appendChild(span);
  });
  return pre;
}

export function buildGuideCodeBlock(source: string, lang: SourceLang): HTMLElement {
  const pre = document.createElement('pre');
  pre.className = 'code-block code-block-flush guide-code';
  pre.setAttribute('data-lang', lang);
  const lines = source.replace(/\r\n/g, '\n').split('\n');
  lines.forEach((line, idx) => {
    if (idx > 0) pre.appendChild(document.createTextNode('\n'));
    const span = document.createElement('span');
    highlightLineByLang(span, line, lang);
    pre.appendChild(span);
  });
  return pre;
}
