delete process.env.JWT_SECRET;
const { loadEnvFile } = require('./backend/env.cjs');
loadEnvFile();
console.log(JSON.stringify({
  hasSecret: typeof process.env.JWT_SECRET === 'string' && process.env.JWT_SECRET.length > 0,
  secretLen: (process.env.JWT_SECRET || '').length,
  supabaseVars: Object.keys(process.env).filter((k) => k.startsWith('VITE_SUPABASE')),
}));