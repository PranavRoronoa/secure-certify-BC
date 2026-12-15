import mongoose from 'mongoose';

/*
 * Append-only, hash-chained security audit trail. Each row commits to the one
 * before it, so editing or removing a row in the middle is detectable.
 */
const securityAuditEventSchema = new mongoose.Schema(
  {
    seq: { type: Number, required: true, unique: true },
    at: { type: Date, required: true },
    actor_id: { type: String, default: null },
    actor_code: { type: String, default: null },
    actor_role: { type: String, default: null },
    action: { type: String, required: true },
    document_ref: { type: String, default: null },
    certificate_id: { type: String, default: null },
    result: { type: String, default: null },
    success: { type: Boolean, default: true },
    tx_hash: { type: String, default: null },
    // JSON text, so the hashed bytes survive the round trip exactly.
    detail: { type: String, default: null },
    is_demo: { type: Boolean, default: false },
    prev_hash: { type: String, default: null },
    hash: { type: String, required: true },
  },
  { collection: 'security_audit_events', versionKey: false }
);

securityAuditEventSchema.index({ certificate_id: 1, seq: -1 });
securityAuditEventSchema.index({ document_ref: 1, seq: -1 });
securityAuditEventSchema.index({ action: 1, seq: -1 });
securityAuditEventSchema.index({ is_demo: 1, seq: -1 });

export default mongoose.model('SecurityAuditEvent', securityAuditEventSchema);
