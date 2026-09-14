import express from 'express';
import multer from 'multer';
import path from 'path';
import fs from 'fs';
import crypto from 'crypto';
import { requireAuth } from '../middleware/authorize.js';
import { rateLimit } from '../utils/rateLimit.js';

const router = express.Router();
const uploadDir = path.resolve(import.meta.dirname, '..', '..', 'uploads');

if (!fs.existsSync(uploadDir)) {
  fs.mkdirSync(uploadDir, { recursive: true });
}

const MAX_FILE_BYTES = 10 * 1024 * 1024; // 10 MB
const ALLOWED_BUCKET = 'certificates';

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
    const providerDir = path.join(uploadDir, ALLOWED_BUCKET, req.authUser.id);
    fs.mkdir(providerDir, { recursive: true }, (err) => cb(err, providerDir));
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
  } catch (err) {
    return false;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function safeUnlink(filePath) {
  try {
    if (filePath && fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch (err) {
    console.error('Failed to remove rejected upload:', err);
  }
}

const uploadLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 100,
  keyFn: (req) => req.ip,
});

router.post(
  /^\/v1\/object\/([^\/]+)\/(.*)$/,
  uploadLimiter,
  requireAuth,
  (req, res, next) => {
    if (!['certificate_provider', 'student_admin'].includes(req.authUser.role)) {
      return res.status(403).json({ error: 'Only certificate providers and student admins can upload certificates' });
    }
    if (req.params[0] !== ALLOWED_BUCKET) {
      return res.status(400).json({ error: 'Invalid storage bucket' });
    }
    next();
  },
  (req, res, next) => {
    upload.single('file')(req, res, (err) => {
      if (!err) return next();
      if (err instanceof UploadRejected) {
        return res.status(400).json({ error: err.message });
      }
      if (err && err.code === 'LIMIT_FILE_SIZE') {
        return res.status(413).json({
          error: `That file is too large. The maximum certificate size is ${MAX_FILE_BYTES / (1024 * 1024)} MB.`,
        });
      }
      console.error('Upload error:', err);
      return res.status(400).json({ error: 'The file could not be uploaded.' });
    });
  },
  (req, res) => {
    if (!req.file) return res.status(400).json({ error: 'No file uploaded' });

    const ext = extensionOf(req.file.originalname);
    if (!magicBytesMatch(req.file.path, ext)) {
      safeUnlink(req.file.path);
      return res.status(400).json({
        error: 'The file contents do not match a valid PDF, JPG or PNG. The upload was rejected.',
      });
    }

    const storedPath = `${req.authUser.id}/${req.file.filename}`;
    const publicUrl = `http://localhost:3001/uploads/${ALLOWED_BUCKET}/${storedPath}`;
    res.json({ Key: `${ALLOWED_BUCKET}/${storedPath}`, publicUrl });
  }
);

export default router;