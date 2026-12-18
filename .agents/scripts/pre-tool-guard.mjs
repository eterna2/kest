import fs from 'node:fs';
import path from 'node:path';

function readStdin() {
  return fs.readFileSync(0, 'utf8');
}

function deny(reason) {
  process.stdout.write(JSON.stringify({ decision: 'deny', reason }));
  process.exit(0);
}

function allow() {
  process.stdout.write('{}');
  process.exit(0);
}

function normalizePath(p) {
  return String(p || '').replace(/\\/g, '/').toLowerCase();
}

try {
  const raw = readStdin().trim();
  if (!raw) allow();
  const payload = JSON.parse(raw);
  const toolName = payload?.toolCall?.name || '';
  const args = payload?.toolCall?.args || {};

  // 1. Protect archived/v0.3/ and immutable specs from edits
  if (toolName === 'write_file' || toolName === 'edit_file') {
    const target = normalizePath(args.Path || args.path || '');
    if (
      target.includes('/archived/') ||
      target.startsWith('archived/') ||
      target.endsWith('/spec/spec-v0.3.0.md')
    ) {
      deny('Modifications to archived/ or immutable spec/SPEC-v0.3.0.md are prohibited.');
    }

    // Prevent writing obvious live secret patterns into workspace files
    const content = String(args.Content || args.Replacement || '');
    const secretRe =
      /(?:AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{20,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/;
    if (secretRe.test(content)) {
      deny('Refused write containing a high-confidence private key or cloud token literal.');
    }
  }

  // 2. Guard destructive shell actions targeting archived/ or sensitive host key stores
  if (toolName === 'run_command') {
    const cmd = String(args.CommandLine || args.command || '');
    const lower = cmd.toLowerCase();
    if (
      /(?:^|\s)(?:rm\s+-rf\s+[/~]|remove-item\b[^\n]*archived[/\\]|del\b[^\n]*archived[/\\])/i.test(
        lower,
      )
    ) {
      deny('Destructive command targeting root/home or archived/ is blocked.');
    }
    if (/(?:cat|type|get-content)\s+[^\n]*(?:\.ssh[/\\]id_|aws[/\\]credentials)/i.test(lower)) {
      deny('Direct shell reading of host SSH private keys or AWS credentials is blocked.');
    }
  }

  allow();
} catch (err) {
  // User/workspace PreToolUse hooks fail open on crash/non-zero; exit 0 with explicit deny on parser/guard errors
  deny(`PreToolUse safety guard failed closed: ${err?.message || 'unknown error'}`);
}
