import mongoose from 'mongoose';

/*
 * The signature over a document's SHA-256 and the state of its blockchain
 * registration. One per certificate (unique, sparse: demonstration documents
 * have no certificate_id at all, which is why it has no default).
 */
const documentAttestationSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true },
    document_ref: { type: String, required: true, unique: true },
    certificate_id: { type: String },
    is_demo: { type: Boolean, default: false },
    title: { type: String, default: '' },
    file_type: { type: String, default: 'pdf' },
    // Demonstration documents only; real documents resolve through the certificate.
    demo_file: { type: String, default: null },

    issuer_user_id: { type: String, required: true },
    issuer_name: { type: String, default: '' },
    key_id: { type: String, required: true },
    key_version: { type: Number, required: true },
    key_fingerprint: { type: String, required: true },
    algorithm: { type: String, required: true },

    sha256: { type: String, required: true },
    signed_payload: { type: String, required: true },
    signature: { type: String, required: true },
    signed_at: { type: Date, required: true },
    signed_by: { type: mongoose.Schema.Types.Mixed, default: null },
    ocr_status: { type: String, default: null },

    chain: {
      status: {
        type: String,
        enum: ['NOT_SUBMITTED', 'SUBMITTING', 'PENDING', 'CONFIRMED', 'FAILED'],
        default: 'NOT_SUBMITTED',
      },
      tx_hash: { type: String, default: null },
      block_number: { type: Number, default: null },
      block_hash: { type: String, default: null },
      block_timestamp: { type: Date, default: null },
      contract_address: { type: String, default: null },
      chain_id: { type: Number, default: null },
      submitted_at: { type: Date, default: null },
      confirmed_at: { type: Date, default: null },
      locked_at: { type: Date, default: null },
      attempts: { type: Number, default: 0 },
      error: { type: String, default: null },
      // Earlier registrations, kept when a reset development chain forces a new one.
      history: { type: [mongoose.Schema.Types.Mixed], default: [] },
    },

    last_verification: {
      at: { type: Date, default: null },
      verdict: { type: String, default: null },
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'security_attestations',
  }
);

documentAttestationSchema.index({ certificate_id: 1 }, { unique: true, sparse: true });
documentAttestationSchema.index({ sha256: 1 });
documentAttestationSchema.index({ 'chain.status': 1 });
documentAttestationSchema.index({ is_demo: 1, signed_at: -1 });

export default mongoose.model('DocumentAttestation', documentAttestationSchema);
