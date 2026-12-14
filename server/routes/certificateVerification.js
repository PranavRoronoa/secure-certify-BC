// AI-assisted certificate verification by file upload.
//
//   POST /api/certificate-verification/upload   (multipart, field "file")
//
// The pipeline is a sequence of SEPARATE stages, each reported on its own so a
// human can see exactly which check said what:
//
//   validate file → temp store → SHA-256 → AI extraction (advisory) →
//   record matching → field comparison → file integrity → ledger → lifecycle →
//   final verdict → audit event → safe response → temp cleanup
//
// The AI never decides the outcome. The verdict is computed by
// services/verificationMatching.js from the existing records plus the
// authoritative checks the app already owns (SHA-256, ledger, lifecycle). The
// AI's structured output is used only to locate a candidate record and to
// explain a field-by-field comparison.

import express from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { requireAuth } from '../middleware/authorize.js';
import { rateLimit } from '../utils/rateLimit.js';
import { Certificate, Profile } from '../models/index.js';
import { computeFileHash, computeIntegrityResult } from '../utils/fileAccess.js';
import { verifyCertificateOnChain } from '../services/ledger.js';
import { computeValidity } from '../services/lifecycle.js';
import { recordTrackingEvent } from '../services/tracking.js';
import { publishTrackingEvent } from '../services/realtime.js';
import { extractCertificate, confidenceThreshold } from '../services/aiExtraction.js';
import { findCertificateMatch, compareFields, decideVerdict } from '../services/verificationMatching.js';
import { canVerifyCertificate } from '../services/grants.js';
import { summariseCertificate } from '../services/security/attestation.js';

const router = express.Router();

// Temp area for uploads under verification. Separate from uploads/certificates
// (the issued-file store) so a verification upload can never be mistaken for an
// issued certificate, and is always removed after processing.
const UPLOADS_ROOT = path.resolve(import.meta.dirname, '..', '..', 'uploads');
const TEMP_DIR = path.join(UPLOADS_ROOT, 'tmp', 'verify');
fs.mkdirSync(TEMP_DIR, { recursive: true });

const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB, matching storage.js

const ALLOWED_TYPES = {
  pdf: ['application/pdf'],
  jpg: ['image/jpeg'],
  jpeg: ['image/jpeg'],
  png: ['image/png'],
};

const MAGIC_BYTES = {
  pdf: [Buffer.from('%PDF')],
  png: [Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])],
  jpg: [Buffer.from([0xff, 0xd8, 0xff])],
  jpeg: [Buffer.from([0xff, 0xd8, 0xff])],
};

class UploadRejected extends Error {
  constructor(message) {
    super(message);
    this.name = 'UploadRejected';
  }
}

function extensionOf(originalName) {
  return path.extname(originalName || '').replace('.', '').toLowerCase();
}

const storage = multer.diskStorage({
  destination(req, file, cb) {
    cb(null, TEMP_DIR);
  },
  filename(req, file, cb) {
    cb(null, `${crypto.randomUUID()}.${extensionOf(file.originalname)}`);
  },
});

const upload = multer({
  storage,
  limits: { fileSize: MAX_FILE_BYTES, files: 1 },
  fileFilter(req, file, cb) {
    const ext = extensionOf(file.originalname);
    const accepted = ALLOWED_TYPES[ext];
    if (!accepted) {
      return cb(new UploadRejected(`Unsupported file type ".${ext || 'unknown'}". Allowed: PDF, JPG, JPEG, PNG.`));
    }
    if (!accepted.includes(file.mimetype)) {
      return cb(new UploadRejected('The file content type does not match its extension.'));
    }
    cb(null, true);
  },
});

function magicBytesMatch(filePath, ext) {
  const signatures = MAGIC_BYTES[ext];
  if (!signatures) return false;
  const longest = Math.max(...signatures.map((s) => s.length));
  const head = Buffer.alloc(longest);
  let fd;
  try {
    fd = fs.openSync(filePath, 'r');
    const bytesRead = fs.readSync(fd, head, 0, longest, 0);
    return signatures.some((sig) => bytesRead >= sig.length && head.subarray(0, sig.length).equals(sig));
  } catch (_err) {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function safeUnlink(filePath) {
  try {
    if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch (err) {
    console.error('Failed to remove verification temp file:', err);
  }
}

// A verification upload runs OCR + an AI call + several file hashes. It is
// bounded per user/IP so it cannot be used to exhaust the machine.
const verifyLimiter = rateLimit({
  windowMs: 5 * 60 * 1000,
  max: 20,
  keyFn: (req) => (req.authUser && req.authUser.id) || req.ip,
});

// Mongoose-backed repository handed to the pure matching module. Kept tiny and
// injectable so the matching logic stays unit-testable without a database.
const repo = {
  byHash: (hash) => Certificate.findOne({ sha256_hash: hash }).lean(),
  byId: (id) => Certificate.findOne({ $or: [{ registration_number: id }, { id }] }).lean(),
  byUid: (uid) => Certificate.find({ student_uid: uid }).lean(),
};

// The uploaded-file-vs-record integrity verdict. Distinct from the stored
// record's own integrity: this compares the bytes the user just uploaded
// against the fingerprint recorded at issuance.
function uploadIntegrity(uploadedHash, cert) {
  if (!cert || !cert.sha256_hash) return 'NO_FINGERPRINT';
  return uploadedHash && uploadedHash.toLowerCase() === cert.sha256_hash.toLowerCase()
    ? 'MATCH'
    : 'NOT_ORIGINAL_FILE';
}

router.post(
  '/certificate-verification/upload',
  verifyLimiter,
  requireAuth,
  (req, res, next) => {
    upload.single('file')(req, res, (err) => {
      if (!err) return next();
      if (err instanceof UploadRejected) {
        return res.status(400).json({ error: err.message });
      }
      if (err && err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({ error: `That file is too large. The maximum size is ${MAX_FILE_BYTES / (1024 * 1024)} MB.` });
      }
      if (err && err.code === 'LIMIT_FILE_COUNT') {
        return res.status(400).json({ error: 'Only one file can be verified at a time.' });
      }
      console.error('Verification upload error:', err);
      return res.status(400).json({ error: 'The file could not be uploaded.' });
    });
  },
  async (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    const tempPath = req.file.path;
    const ext = extensionOf(req.file.originalname);

    try {
      // --- Stage 1: file validation (magic bytes) ---------------------------
      if (!magicBytesMatch(tempPath, ext)) {
        return res.status(400).json({
          error: 'The file contents do not match a valid PDF, JPG or PNG. The upload was rejected.',
        });
      }

      // --- Stage 2: SHA-256 of the uploaded bytes ---------------------------
      let uploadedHash = null;
      try {
        uploadedHash = await computeFileHash(tempPath);
      } catch (_err) {
        uploadedHash = null;
      }

      // --- Stage 3: AI extraction (advisory only) ---------------------------
      const requestId = crypto.randomUUID();
      const extraction = await extractCertificate({
        filePath: tempPath,
        fileType: ext,
        requestId,
        allowedRoot: TEMP_DIR,
      });

      // --- Stage 4: record matching -----------------------------------------
      const matchResult = await findCertificateMatch({
        extracted: extraction.fields,
        uploadedHash,
        repo,
      });
      const cert = matchResult.match;

      // --- Stage 5-8: comparison, integrity, ledger, lifecycle --------------
      let ownerFullName = null;
      let fieldComparison = [];
      let integrity = 'NO_FINGERPRINT';
      let storedIntegrityResult = null;
      let ledger = { result: 'NOT_ANCHORED', anchoredAt: null };
      let validity = { validity: 'UNKNOWN', validUntil: null, supersededBy: null };

      if (cert) {
        if (cert.student_id) {
          const profile = await Profile.findOne({ id: cert.student_id }).select('full_name').lean();
          ownerFullName = profile?.full_name || null;
        }

        fieldComparison = compareFields({ extracted: extraction.fields, record: cert, ownerFullName });
        integrity = uploadIntegrity(uploadedHash, cert);

        // The record's OWN stored file vs its recorded fingerprint (tamper of
        // the stored original, independent of this upload).
        const storedIntegrity = await computeIntegrityResult(cert);
        storedIntegrityResult = storedIntegrity.result;

        // Does the uploaded file match the anchored fingerprint on the ledger?
        const chain = await verifyCertificateOnChain({
          certificateId: cert.id,
          certificateReference: cert.qr_token,
          currentSha256Hash: uploadedHash,
        });
        ledger = { result: chain.result, anchoredAt: chain.anchor?.anchoredAt || null };

        validity = await computeValidity(cert);
      }

      // --- Stage 9: final verdict -------------------------------------------
      const verdict = decideVerdict({
        matchResult,
        fieldComparison,
        integrity,
        storedIntegrity: storedIntegrityResult,
        validity: validity.validity,
        extraction: {
          available: extraction.available,
          confidence: extraction.confidence,
          invalidJson: extraction.invalidJson,
          missingKeyFields: extraction.missingKeyFields,
        },
        confidenceThreshold: confidenceThreshold(),
      });

      // --- Stage 10: audit event on the matched record ----------------------
      if (cert) {
        await recordTrackingEvent(cert.id, 'external_verification', req.authUser, {
          result: verdict.result,
          matchedBy: matchResult.matchedBy,
          fileIntegrity: integrity,
        });
        publishTrackingEvent('certificate', cert.id, {
          action: 'external_verification',
          at: new Date().toISOString(),
        });
      }

      // --- Stage 11: safe response ------------------------------------------
      // Never expose qr_token, file_url, provider_id, student_id, or the raw
      // stored hash.
      //
      // A match can be reached by typing a certificate number into a document,
      // and numbers are sequential. So what the record says is shown only to
      // someone with a claim on it, or to whoever already holds the exact file.
      // Everyone else gets the verdict and which fields agreed, nothing from the
      // record itself.
      const showRecord = Boolean(cert) && (
        integrity === 'MATCH' || await canVerifyCertificate(req.authUser, cert)
      );
      const withheld = Boolean(cert) && !showRecord;

      const response = {
        result: verdict.result,
        reasons: verdict.reasons,
        manualReviewRecommended: verdict.manualReviewRecommended,
        flags: verdict.flags,
        confidenceThreshold: confidenceThreshold(),

        extraction: {
          available: extraction.available,
          status: extraction.status,
          fields: extraction.fields,
          confidence: extraction.confidence,
          missingFields: extraction.missingFields,
          suspiciousObservations: extraction.suspiciousObservations,
          warnings: extraction.warnings,
          extractedTextLength: extraction.extractedText ? extraction.extractedText.length : 0,
          model: extraction.model,
          error: extraction.error,
          note: extraction.note,
        },

        match: cert
          ? {
              found: true,
              matchedBy: matchResult.matchedBy,
              detailsWithheld: withheld,
              candidateCount: showRecord ? matchResult.candidateCount : null,
              certificateId: showRecord ? cert.id : null,
              certificateName: showRecord ? cert.certificate_name : null,
              studentUid: showRecord ? cert.student_uid || null : null,
              issuedAt: showRecord && cert.issued_at ? new Date(cert.issued_at).toISOString() : null,
              validUntil: showRecord && cert.valid_until ? new Date(cert.valid_until).toISOString() : null,
              fieldComparison: showRecord
                ? fieldComparison
                : fieldComparison.map((row) => ({ ...row, recordValue: null })),
            }
          : { found: false, matchedBy: null, candidateCount: matchResult.candidateCount, ambiguous: matchResult.ambiguous },

        integrity: {
          // Uploaded-file vs recorded fingerprint.
          result: integrity,
          // The record's own stored file vs its fingerprint.
          storedFile: storedIntegrityResult,
        },

        ledger: withheld ? { ...ledger, anchoredAt: null } : ledger,

        // Whether the uploaded bytes are the ones the issuer signed.
        security: cert ? await summariseCertificate(cert.id, uploadedHash) : null,

        lifecycle: cert
          ? {
              result: validity.validity,
              validUntil: showRecord ? validity.validUntil : null,
              supersededBy: showRecord ? validity.supersededBy : null,
            }
          : { result: 'UNKNOWN', validUntil: null, supersededBy: null },

        file: {
          fileType: ext,
          sizeBytes: (() => { try { return fs.statSync(tempPath).size; } catch { return null; } })(),
          // A short prefix only — enough to correlate, never the full digest of
          // an unverified file echoed back.
          sha256Prefix: uploadedHash ? uploadedHash.slice(0, 12) : null,
        },

        disclaimer:
          'AI is used only to read the document. Authenticity is determined by the certificate '
          + 'record, SHA-256 file integrity, the local hash-linked ledger and the certificate '
          + 'lifecycle — not by AI. This is not a legal attestation.',
      };

      return res.json({ data: response });
    } catch (err) {
      console.error('Certificate verification error:', err);
      return res.status(500).json({ error: 'Verification could not be completed. Please try again or request a manual review.' });
    } finally {
      // --- Stage 12: always remove the temp file ----------------------------
      safeUnlink(tempPath);
    }
  }
);

export default router;
