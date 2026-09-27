import mongoose from 'mongoose';

const certificateSchema = new mongoose.Schema(
  {
    id: {
      type: String,
      required: true,
      unique: true,
    },
    provider_id: {
      type: String,
      required: true,
    },
    student_id: {
      type: String,
      required: false,
    },
    student_uid: {
      type: String,
      default: '',
    },
    certificate_name: {
      type: String,
      required: true,
    },
    // The reference/number printed on the certificate itself (e.g. "CERT-2026-00125").
    // This is the number a verifier reads off the physical document and the field
    // AI-assisted verification compares against — never the internal `id` UUID.
    registration_number: {
      type: String,
      default: null,
    },
    file_url: {
      type: String,
      required: true,
    },
    file_type: {
      type: String,
      required: true,
    },
    status: {
      type: String,
      default: 'draft',
      enum: ['draft', 'issued', 'revoked', 'superseded'],
    },
    sha256_hash: {
      type: String,
      default: null,
    },
    qr_token: {
      type: String,
      default: null,
    },
    certificate_ocr_status: {
      type: String,
      default: null,
    },
    certificate_ocr_data: {
      type: mongoose.Schema.Types.Mixed,
      default: null,
    },
    certificate_ocr_processed_at: {
      type: Date,
      default: null,
    },
    certificate_ai_status: {
      type: String,
      default: null,
    },
    certificate_ai_analysis: {
      type: mongoose.Schema.Types.Mixed,
      default: null,
    },
    certificate_ai_analyzed_at: {
      type: Date,
      default: null,
    },
    blockchain_status: {
      type: String,
      default: null,
    },
    blockchain_tx_hash: {
      type: String,
      default: null,
    },
    blockchain_anchored_at: {
      type: Date,
      default: null,
    },
    blockchain_reference: {
      type: String,
      default: null,
    },
    ipfs_cid: {
      type: String,
      default: null,
    },
    ipfs_published_at: {
      type: Date,
      default: null,
    },
    revoked_at: {
      type: Date,
      default: null,
    },
    issued_at: {
      type: Date,
      default: null,
    },
    valid_until: {
      type: Date,
      default: null,
    },
    supersedes_certificate_id: {
      type: String,
      default: null,
    },
    superseded_by_certificate_id: {
      type: String,
      default: null,
    },
    events: [
      {
        action: {
          type: String,
          required: true,
        },
        at: {
          type: Date,
          default: null,
        },
        by: {
          type: String,
          default: null,
        },
        detail: {
          type: mongoose.Schema.Types.Mixed,
          default: null,
        },
      },
      { _id: false },
    ],
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'certificates',
  }
);

certificateSchema.index({ provider_id: 1 });
certificateSchema.index({ student_id: 1 });
certificateSchema.index({ student_uid: 1 });
certificateSchema.index({ status: 1 });
certificateSchema.index({ qr_token: 1 }, { unique: true, sparse: true });
certificateSchema.index({ sha256_hash: 1 });
certificateSchema.index({ certificate_name: 1 });
// The public tracker's lookup key, so it has to be unique — two certificates
// answering to one printed number would make a verifier's lookup ambiguous, and
// sparse because a certificate predating this index may not have one.
certificateSchema.index({ registration_number: 1 }, { unique: true, sparse: true });
certificateSchema.index({ issued_at: 1 });
certificateSchema.index({ valid_until: 1 });
certificateSchema.index({ revoked_at: 1 });
certificateSchema.index({ created_at: 1 });

const Certificate = mongoose.model('Certificate', certificateSchema);

export default Certificate;