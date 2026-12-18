import fs from 'node:fs';
import path from 'node:path';

function readStdin() {
  return fs.readFileSync(0, 'utf8');
}

function collectJsonFiles(dir, out = []) {
  if (!fs.existsSync(dir)) return out;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'plugins') continue;
      collectJsonFiles(full, out);
    } else if (entry.isFile() && entry.name.endsWith('.json')) {
      out.push(full);
    }
  }
  return out;
}

try {
  const raw = readStdin().trim();
  if (!raw) {
    process.stdout.write('{}');
    process.exit(0);
  }
  const payload = JSON.parse(raw);
  const shouldGate =
    payload?.terminationReason === 'NO_TOOL_CALL' &&
    payload?.fullyIdle === true &&
    payload?.continuationActive !== true;

  if (!shouldGate) {
    process.stdout.write('{}');
    process.exit(0);
  }

  const agentsDir = path.resolve(process.cwd());
  const jsonFiles = collectJsonFiles(agentsDir);
  const broken = [];
  for (const f of jsonFiles) {
    try {
      JSON.parse(fs.readFileSync(f, 'utf8'));
    } catch (e) {
      broken.push(`${path.basename(f)}: ${e.message}`);
    }
  }

  if (broken.length > 0) {
    process.stdout.write(
      JSON.stringify({
        decision: 'continue',
        reason: `Invalid JSON in .agents/: ${broken.join('; ')}. Fix before finishing.`,
      }),
    );
    process.exit(0);
  }

  process.stdout.write('{}');
  process.exit(0);
} catch {
  process.stdout.write('{}');
  process.exit(0);
}
