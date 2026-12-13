/*
 * Security audit trail and alerts.
 *
 * Audit rows are hash-chained. The chain detects a row that was edited or
 * removed from the middle; it cannot by itself detect the newest rows being
 * truncated, which is why `verifyAuditChain` also reports the head hash for an
 * operator to keep elsewhere.
 */
import crypto from 'crypto';
import { SecurityAuditEvent, SecurityAlert } from '../../models/index.js';

function hashRow(row) {
  return crypto.createHash('sha256').update(JSON.stringify([
    row.seq,
    new Date(row.at).toISOString(),
    row.actor_id ?? null,
    row.actor_code ?? null,
    row.actor_role ?? null,
    row.action,
    row.document_ref ?? null,
    row.certificate_id ?? null,
    row.result ?? null,
    row.success,
    row.tx_hash ?? null,
    row.detail ?? null,
    row.is_demo,
    row.prev_hash ?? null,
  ])).digest('hex');
}

let queue = Promise.resolve();

async function append(entry) {
  // Retried on a duplicate seq: another process appended between read and write.
  for (let attempt = 0; attempt < 5; attempt++) {
    const last = await SecurityAuditEvent.findOne().sort({ seq: -1 }).select('seq hash').lean();
    const row = {
      seq: (last?.seq || 0) + 1,
      at: new Date(),
      actor_id: entry.actor?.id || null,
      actor_code: entry.actor?.userCode || null,
      actor_role: entry.actor?.role || null,
      action: entry.action,
      document_ref: entry.documentRef || null,
      certificate_id: entry.certificateId || null,
      result: entry.result || null,
      success: entry.success !== false,
      tx_hash: entry.txHash || null,
      detail: entry.detail ? JSON.stringify(entry.detail) : null,
      is_demo: Boolean(entry.isDemo),
      prev_hash: last?.hash || null,
    };
    row.hash = hashRow(row);
    try {
      await SecurityAuditEvent.create(row);
      return row;
    } catch (err) {
      if (err.code !== 11000) throw err;
    }
  }
  throw new Error('Could not append to the security audit trail');
}

/** Never throws into the caller: a failed audit write is logged loudly. */
function recordAudit(entry) {
  const result = queue.then(() => append(entry)).catch((err) => {
    console.error('SECURITY AUDIT WRITE FAILED (%s): %s', entry.action, err.message);
    return null;
  });
  queue = result;
  return result;
}

async function raiseAlert({ type, severity = 'high', message, documentRef = null, certificateId = null, isDemo = false }) {
  const now = new Date();
  try {
    await SecurityAlert.updateOne(
      { type, document_ref: documentRef, status: 'open' },
      {
        $setOnInsert: { id: crypto.randomUUID(), at: now, certificate_id: certificateId, is_demo: isDemo, severity },
        $set: { last_seen_at: now, message },
        $inc: { occurrences: 1 },
      },
      { upsert: true }
    );
  } catch (err) {
    if (err.code !== 11000) console.error('Could not raise security alert %s: %s', type, err.message);
  }
  console.warn('SECURITY ALERT [%s] %s (%s)', type, message, documentRef || '-');
}

async function verifyAuditChain() {
  let previous = null;
  let expectedSeq = 1;
  let count = 0;
  for await (const row of SecurityAuditEvent.find().sort({ seq: 1 }).lean().cursor()) {
    if (row.seq !== expectedSeq || (row.prev_hash || null) !== previous || hashRow(row) !== row.hash) {
      return { intact: false, checked: count, brokenAtSeq: row.seq };
    }
    previous = row.hash;
    expectedSeq += 1;
    count += 1;
  }
  return { intact: true, checked: count, headHash: previous };
}

export { recordAudit, raiseAlert, verifyAuditChain };
