import mongoose from 'mongoose';

/*
 * One ML-DSA key version belonging to one issuer. This collection IS the trust
 * registry: a signature is only attributed to a trusted issuer when its key is
 * listed here, not revoked, and the issuer account still holds the provider
 * role.
 *
 * The private key is never stored. `wrapped_seed` is the 32-byte ML-DSA seed
 * encrypted with AES-256-GCM under a master key that lives outside MongoDB.
 */
const issuerKeySchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true },
    issuer_user_id: { type: String, required: true },
    issuer_name: { type: String, default: '' },
    issuer_code: { type: String, default: null },
    key_version: { type: Number, required: true },
    algorithm: { type: String, required: true },
    public_key: { type: String, required: true },
    fingerprint: { type: String, required: true },
    wrapped_seed: {
      v: Number,
      iv: String,
      tag: String,
      ct: String,
    },
    // Optional second copy of the seed, encapsulated to an offline ML-KEM key.
    recovery: { type: mongoose.Schema.Types.Mixed, default: null },
    status: { type: String, enum: ['active', 'retired', 'revoked'], default: 'active' },
    is_demo: { type: Boolean, default: false },
    approved_by: { type: String, default: null },
    retired_at: { type: Date, default: null },
    revoked_at: { type: Date, default: null },
    revoked_reason: { type: String, default: null },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'security_issuer_keys',
  }
);

issuerKeySchema.index({ issuer_user_id: 1, key_version: 1 }, { unique: true });
// At most one active key per issuer, enforced by the database.
issuerKeySchema.index(
  { issuer_user_id: 1 },
  { unique: true, partialFilterExpression: { status: 'active' }, name: 'one_active_key_per_issuer' }
);

export default mongoose.model('IssuerKey', issuerKeySchema);
