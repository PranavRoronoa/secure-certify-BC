#!/usr/bin/env node
/**
 * Batch OCR for the synthetic smoke-test corpus.
 *
 *   node ml/ocr_batch.mjs --manifest data/manifests/synthetic.manifest.json \
 *                         --images   data/synthetic/smoke1000 \
 *                         --out      data/processed/smoke1000.ocr.jsonl
 *
 * This is a HARNESS, not a reimplementation. It calls `runOcr` from
 * server/services/ocr.js verbatim - the same function the application calls on a real
 * upload - so the features the Python side computes are derived from the
 * production OCR path rather than from invented values. server/services/ocr.js is
 * imported read-only and is not modified.
 *
 * Nothing is downloaded: eng.traineddata already sits at the repository root
 * and tesseract.js caches to the working directory, which is why this script
 * chdir's there rather than relying on how it was invoked.
 *
 * Output is JSON Lines, one object per sample, appended as each file finishes.
 * The run is resumable and shardable, because a thousand real OCR passes take
 * minutes and a crash at sample 900 should not cost the first 899.
 */

'use strict';

import fs from 'fs';
import path from 'path';

const ML_DIR = import.meta.dirname;
const ROOT = path.dirname(ML_DIR);

// tesseract.js resolves its traineddata cache relative to the working
// directory. Anchoring here means the language file is found no matter where
// the command was typed - and means nothing is ever fetched over the network.
process.chdir(ROOT);

import { runOcr } from '../server/services/ocr.js';

function parseArgs(argv) {
  const out = { shard: 0, shards: 1, limit: 0 };
  for (let i = 0; i < argv.length; i += 1) {
    const key = argv[i];
    if (key === '--manifest') out.manifest = argv[++i];
    else if (key === '--images') out.images = argv[++i];
    else if (key === '--out') out.out = argv[++i];
    else if (key === '--limit') out.limit = parseInt(argv[++i], 10) || 0;
    else if (key === '--shard') {
      const [a, b] = String(argv[++i]).split('/');
      out.shard = parseInt(a, 10) || 0;
      out.shards = parseInt(b, 10) || 1;
    } else throw new Error(`unknown argument ${key}`);
  }
  for (const required of ['manifest', 'images', 'out']) {
    if (!out[required]) throw new Error(`--${required} is required`);
  }
  return out;
}

// Sample ids already present in the output file. Read line by line and
// tolerant of a truncated final line, which is exactly what a killed run
// leaves behind.
function alreadyDone(file) {
  const done = new Set();
  if (!fs.existsSync(file)) return done;
  for (const line of fs.readFileSync(file, 'utf8').split('\n')) {
    if (!line.trim()) continue;
    try { done.add(JSON.parse(line).sample_id); } catch (err) { /* truncated */ }
  }
  return done;
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const manifestPath = path.resolve(ML_DIR, args.manifest);
  const imagesDir = path.resolve(ML_DIR, args.images);
  const outPath = path.resolve(ML_DIR, args.out);

  const rows = JSON.parse(fs.readFileSync(manifestPath, 'utf8'));
  fs.mkdirSync(path.dirname(outPath), { recursive: true });

  const done = alreadyDone(outPath);
  // Sort by sample_id so sharding is stable: shard 2 of 4 covers the same
  // samples on every run, whatever order the manifest happens to be in.
  let todo = rows
    .map((r) => r.sample_id)
    .sort()
    .filter((id, i) => i % args.shards === args.shard)
    .filter((id) => !done.has(id));
  if (args.limit) todo = todo.slice(0, args.limit);

  const stream = fs.createWriteStream(outPath, { flags: 'a' });
  const started = Date.now();

  for (let i = 0; i < todo.length; i += 1) {
    const sampleId = todo[i];
    const file = path.join(imagesDir, `${sampleId}.png`);
    let result;
    try {
      result = await runOcr(file, 'png');
    } catch (err) {
      // runOcr is written not to throw, but a harness that dies on sample 400
      // loses the run. Record the failure and keep going.
      result = { status: 'failed', data: null, error: `harness: ${err.message}` };
    }
    stream.write(`${JSON.stringify({
      sample_id: sampleId,
      status: result.status,
      error: result.error || null,
      data: result.data || null,
    })}\n`);

    if ((i + 1) % 25 === 0 || i + 1 === todo.length) {
      const rate = (i + 1) / ((Date.now() - started) / 1000);
      process.stderr.write(
        `shard ${args.shard}/${args.shards}: ${i + 1}/${todo.length} `
        + `(${rate.toFixed(2)}/s)\n`,
      );
    }
  }

  await new Promise((resolve) => stream.end(resolve));
  process.stderr.write(`shard ${args.shard}/${args.shards}: wrote ${todo.length} rows\n`);
}

main().catch((err) => {
  process.stderr.write(`${err.stack || err.message}\n`);
  process.exit(1);
});
