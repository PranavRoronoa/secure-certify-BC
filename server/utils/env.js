import fs from 'fs';
import path from 'path';

// Minimal .env loader (no new dependency): populates process.env from the
// project's existing .env file for keys not already set. Idempotent and
// safe to call from multiple modules/entry points.
function loadEnvFile() {
  const envPath = path.resolve(import.meta.dirname, '..', '..', '.env');
  if (!fs.existsSync(envPath)) return;

  const contents = fs.readFileSync(envPath, 'utf-8');
  for (const rawLine of contents.split('\n')) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;

    const eqIndex = line.indexOf('=');
    if (eqIndex === -1) continue;

    const key = line.slice(0, eqIndex).trim();
    let value = line.slice(eqIndex + 1).trim();
    if (
      (value.startsWith('"') && value.endsWith('"')) ||
      (value.startsWith("'") && value.endsWith("'"))
    ) {
      value = value.slice(1, -1);
    }

    if (key && !(key in process.env)) {
      process.env[key] = value;
    }
  }
}

export { loadEnvFile };