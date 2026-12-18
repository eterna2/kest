import fs from 'node:fs';
import path from 'node:path';

const WEBSITE_ROOT = path.resolve(import.meta.dirname, '..');
const DIST_DIR = path.resolve(WEBSITE_ROOT, 'dist');
const ALLOWED_EXTERNAL_PREFIXES = ['http://', 'https://', 'mailto:', 'data:'];

if (!fs.existsSync(DIST_DIR)) {
  throw new Error(`Missing built dist directory: ${DIST_DIR}`);
}

const HTML_ENTITY_MAP = {
  '&amp;': '&',
  '&lt;': '<',
  '&gt;': '>',
  '&quot;': '"',
  '&#39;': "'",
};

function decodeEntities(value) {
  return value.replace(/&(?:amp|lt|gt|quot|#39);/g, (entity) => HTML_ENTITY_MAP[entity] ?? entity);
}

function safeDecodeURIComponent(value) {
  try {
    return { ok: true, value: decodeURIComponent(value) };
  } catch {
    return { ok: false, value };
  }
}

function collectHtmlFiles(dir) {
  const results = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === '_pagefind') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...collectHtmlFiles(full));
    } else if (entry.name.endsWith('.html')) {
      results.push(full);
    }
  }
  return results;
}

const idCache = new Map();
function getHtmlIds(filePath) {
  if (idCache.has(filePath)) return idCache.get(filePath);
  const html = fs.readFileSync(filePath, 'utf8');
  const ids = new Set();
  for (const m of html.matchAll(/\bid\s*=\s*(?:"([^"]+)"|'([^']+)')/g)) {
    const rawId = m[1] ?? m[2];
    if (rawId) ids.add(decodeEntities(rawId));
  }
  idCache.set(filePath, ids);
  return ids;
}

function isContainedInDist(resolvedPath) {
  return resolvedPath === DIST_DIR || resolvedPath.startsWith(`${DIST_DIR}${path.sep}`);
}

function resolveDistTarget(urlPath) {
  const withoutQuery = urlPath.split('?')[0];
  const decoded = safeDecodeURIComponent(withoutQuery);
  if (!decoded.ok) {
    return { error: `malformed percent-encoding in path "${urlPath}"` };
  }
  const clean = decoded.value;
  if (clean === '/' || clean === '') {
    const idx = path.join(DIST_DIR, 'index.html');
    return fs.existsSync(idx) && fs.statSync(idx).isFile() ? { file: idx } : { error: null };
  }
  const rel = clean.replace(/^\/+/, '');
  const exact = path.resolve(DIST_DIR, rel);
  if (!isContainedInDist(exact)) {
    return { error: `path traversal escapes dist/ for "${urlPath}"` };
  }
  if (fs.existsSync(exact) && fs.statSync(exact).isFile()) return { file: exact };

  const dirIndex = path.resolve(DIST_DIR, rel, 'index.html');
  if (isContainedInDist(dirIndex) && fs.existsSync(dirIndex) && fs.statSync(dirIndex).isFile()) {
    return { file: dirIndex };
  }

  const htmlExt = path.resolve(DIST_DIR, `${rel}.html`);
  if (isContainedInDist(htmlExt) && fs.existsSync(htmlExt) && fs.statSync(htmlExt).isFile()) {
    return { file: htmlExt };
  }
  return { error: null };
}

const htmlFiles = collectHtmlFiles(DIST_DIR);
const failures = [];

for (const file of htmlFiles) {
  const relSource = path.relative(DIST_DIR, file).replace(/\\/g, '/');
  const html = fs.readFileSync(file, 'utf8');

  for (const m of html.matchAll(/\bhref\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) {
    const rawHref = (m[1] ?? m[2] ?? '').trim();
    const href = decodeEntities(rawHref);

    if (href === '') {
      failures.push(`${relSource}: empty href attribute`);
      continue;
    }

    if (href.startsWith('//')) {
      failures.push(`${relSource}: ambiguous protocol-relative href "${href}"`);
      continue;
    }

    if (ALLOWED_EXTERNAL_PREFIXES.some((prefix) => href.toLowerCase().startsWith(prefix))) {
      continue;
    }

    if (href.startsWith('./') || href.startsWith('../') || href.startsWith('archived/')) {
      failures.push(`${relSource}: leaked relative href "${href}"`);
      continue;
    }

    if (href.startsWith('#')) {
      const decodedFrag = safeDecodeURIComponent(href.slice(1));
      if (!decodedFrag.ok) {
        failures.push(`${relSource}: malformed fragment encoding "${href}"`);
      } else if (decodedFrag.value && !getHtmlIds(file).has(decodedFrag.value)) {
        failures.push(`${relSource}: missing self-fragment "#${decodedFrag.value}"`);
      }
      continue;
    }

    if (href.startsWith('/')) {
      const hashIdx = href.indexOf('#');
      const pathPart = hashIdx === -1 ? href : href.slice(0, hashIdx);
      const rawFrag = hashIdx === -1 ? '' : href.slice(hashIdx + 1);
      const resolved = resolveDistTarget(pathPart);
      if (resolved.error) {
        failures.push(`${relSource}: ${resolved.error} in href "${href}"`);
        continue;
      }
      if (!resolved.file) {
        failures.push(`${relSource}: broken internal href "${href}"`);
        continue;
      }
      if (rawFrag && resolved.file.endsWith('.html')) {
        const decodedFrag = safeDecodeURIComponent(rawFrag);
        if (!decodedFrag.ok) {
          failures.push(`${relSource}: malformed fragment encoding in "${href}"`);
        } else if (decodedFrag.value && !getHtmlIds(resolved.file).has(decodedFrag.value)) {
          failures.push(
            `${relSource}: broken fragment "${href}" (no id="${decodedFrag.value}" in ${path.relative(DIST_DIR, resolved.file)})`
          );
        }
      }
      continue;
    }

    failures.push(`${relSource}: unsupported relative or disallowed-scheme href "${href}"`);
  }
}

if (failures.length > 0) {
  console.error(`Link verification failed (${failures.length} errors):`);
  for (const err of failures) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log(`Verified internal links and fragments cleanly across ${htmlFiles.length} HTML pages in dist/.`);
