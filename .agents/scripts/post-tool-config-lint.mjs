import fs from 'node:fs';

function readStdin() {
  return fs.readFileSync(0, 'utf8');
}

try {
  const raw = readStdin().trim();
  if (!raw) {
    process.stdout.write('{}');
    process.exit(0);
  }
  const payload = JSON.parse(raw);
  const toolName = payload?.toolCall?.name || '';
  const args = payload?.toolCall?.args || {};
  const err = payload?.error || '';

  if (!err && (toolName === 'write_file' || toolName === 'edit_file')) {
    const filePath = String(args.Path || args.path || '');
    const norm = filePath.replace(/\\/g, '/').toLowerCase();
    if (norm.includes('/.agents/') && norm.endsWith('.json') && fs.existsSync(filePath)) {
      try {
        JSON.parse(fs.readFileSync(filePath, 'utf8'));
      } catch (jsonErr) {
        process.stdout.write(
          JSON.stringify({
            overwriteResult: `WARNING: Written JSON config ${filePath} is invalid JSON: ${jsonErr.message}`,
          }),
        );
        process.exit(0);
      }
    }
  }

  process.stdout.write('{}');
  process.exit(0);
} catch {
  process.stdout.write('{}');
  process.exit(0);
}
