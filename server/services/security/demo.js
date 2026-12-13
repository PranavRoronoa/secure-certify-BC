/*
 * The live demonstration. Everything here is the real pipeline (real ML-DSA
 * signatures, real transactions, real verification) applied to generated test
 * documents, signed by a separate demonstration issuer and flagged `is_demo`
 * so they never mix with real figures.
 */
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { UPLOADS_ROOT } from '../../utils/fileAccess.js';
import { DocumentAttestation } from '../../models/index.js';
import * as pqc from './pqc.js';
import * as chain from './chain.js';
import { ensureDemoKey } from './issuers.js';
import {
  WorkflowError, newDocumentRef, signDocument, submitAttestation, evaluate, recordVerification,
} from './attestation.js';

const DEMO_DIR = path.join(UPLOADS_ROOT, 'security-demo');
const ORIGINAL_GRADE = 'Grade: B';
const FORGED_GRADE = 'Grade: A';

function assertDemoAllowed() {
  if (!chain.isDevNetwork() && process.env.SECURITY_DEMO_ENABLED !== 'true') {
    throw new WorkflowError('Demonstrations are only available on a development blockchain', 403, 'DEMO_DISABLED');
  }
}

/** A minimal, valid one-page PDF with uncompressed text. */
function buildPdf(lines) {
  const text = lines.map((line, i) => `BT /F1 ${i === 0 ? 16 : 12} Tf 60 ${760 - i * 28} Td (${line}) Tj ET`).join('\n');
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>',
    `<< /Length ${Buffer.byteLength(text)} >>\nstream\n${text}\nendstream`,
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>',
  ];
  let pdf = '%PDF-1.4\n';
  const offsets = objects.map((body, i) => {
    const offset = Buffer.byteLength(pdf);
    pdf += `${i + 1} 0 obj\n${body}\nendobj\n`;
    return offset;
  });
  const xref = Buffer.byteLength(pdf);
  pdf += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n`;
  pdf += offsets.map((o) => `${String(o).padStart(10, '0')} 00000 n \n`).join('');
  pdf += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`;
  return Buffer.from(pdf);
}

async function createDemoDocument(actor) {
  assertDemoAllowed();
  const network = await chain.status();
  if (!network.ready) {
    throw new WorkflowError(`The blockchain is not ready: ${network.message}`, 503, 'CHAIN_NOT_READY');
  }
  const key = await ensureDemoKey(actor);
  const documentRef = newDocumentRef('DEMO');
  const file = buildPdf([
    'SECURITY DEMONSTRATION - NOT A REAL CERTIFICATE',
    'Test candidate: Sample Student',
    'Course: Applied Cryptography',
    ORIGINAL_GRADE,
    `Reference: ${documentRef}`,
  ]);
  fs.mkdirSync(DEMO_DIR, { recursive: true });
  fs.writeFileSync(path.join(DEMO_DIR, `${documentRef}.pdf`), file);
  const att = await signDocument({
    key,
    sha256: pqc.sha256Hex(file),
    documentRef,
    actor,
    extra: { is_demo: true, demo_file: `${documentRef}.pdf`, title: `Demonstration document ${documentRef.slice(-6)}`, file_type: 'pdf' },
  });
  return submitAttestation(att.id, actor);
}

async function findDemo(documentRef) {
  const att = await DocumentAttestation.findOne({ document_ref: documentRef, is_demo: true }).lean();
  if (!att) throw new WorkflowError('Demonstration document not found', 404, 'NOT_FOUND');
  return att;
}

/** The original bytes, or a forged copy with the grade changed. */
function demoFile(att, variant) {
  const file = path.join(DEMO_DIR, path.basename(att.demo_file));
  if (!fs.existsSync(file)) throw new WorkflowError('The demonstration file is missing', 404, 'FILE_MISSING');
  const original = fs.readFileSync(file);
  if (variant !== 'tampered') return original;
  const at = original.indexOf(ORIGINAL_GRADE);
  const forged = Buffer.from(original);
  forged.write(FORGED_GRADE, at);
  return forged;
}

async function verifyDemoUpload(documentRef, upload, actor) {
  assertDemoAllowed();
  const att = await findDemo(documentRef);
  const result = await evaluate(att, { fileHash: pqc.sha256Hex(upload) });
  await recordVerification(att, result, actor, { source: 'demonstration upload' });
  return result;
}

/**
 * Test 3: check the genuine document against a signature that should be
 * rejected. The stored signature is not touched.
 */
async function testInvalidSignature(documentRef, method, actor) {
  assertDemoAllowed();
  const att = await findDemo(documentRef);
  const file = demoFile(att, 'original');
  let signature;
  if (method === 'foreign-key') {
    const { seed } = pqc.generateKeyPair();
    signature = pqc.signPayload(att.signed_payload, seed);
    seed.fill(0);
  } else {
    signature = Buffer.from(att.signature, 'base64');
    signature[crypto.randomInt(64)] ^= 0x01;
  }
  const result = await evaluate(att, { fileHash: pqc.sha256Hex(file), presentedSignature: signature });
  await recordVerification(att, result, actor, {
    source: method === 'foreign-key' ? 'signature made with an unregistered key' : 'signature with one bit flipped',
  });
  return result;
}

export { createDemoDocument, findDemo, demoFile, verifyDemoUpload, testInvalidSignature };
