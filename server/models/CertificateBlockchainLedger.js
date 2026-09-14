import mongoose from 'mongoose';

const certificateBlockchainLedgerSchema = new mongoose.Schema(
  {
    block_index: {
      type: Number,
      required: true,
    },
    certificate_id: {
      type: String,
      required: true,
    },
    certificate_reference: {
      type: String,
      required: true,
    },
    sha256_hash: {
      type: String,
      required: true,
    },
    anchored_at: {
      type: Date,
      required: true,
    },
    previous_block_hash: {
      type: String,
      default: null,
    },
    block_hash: {
      type: String,
      required: true,
    },
    active: {
      type: Number,
      default: 1,
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'certificate_blockchain_ledger',
  }
);

certificateBlockchainLedgerSchema.index({ certificate_id: 1 });
certificateBlockchainLedgerSchema.index({ block_index: 1 }, { unique: true });

const CertificateBlockchainLedger = mongoose.model(
  'CertificateBlockchainLedger',
  certificateBlockchainLedgerSchema
);

export default CertificateBlockchainLedger;