import mongoose from 'mongoose';

const securityAlertSchema = new mongoose.Schema(
  {
    id: { type: String, required: true, unique: true },
    at: { type: Date, required: true },
    last_seen_at: { type: Date, required: true },
    occurrences: { type: Number, default: 1 },
    type: { type: String, required: true },
    severity: { type: String, enum: ['high', 'medium', 'low'], default: 'high' },
    message: { type: String, required: true },
    document_ref: { type: String, default: null },
    certificate_id: { type: String, default: null },
    is_demo: { type: Boolean, default: false },
    status: { type: String, enum: ['open', 'acknowledged'], default: 'open' },
    acknowledged_by: { type: String, default: null },
    acknowledged_at: { type: Date, default: null },
  },
  { collection: 'security_alerts', versionKey: false }
);

securityAlertSchema.index({ status: 1, last_seen_at: -1 });
// Repeats of one problem update one open alert instead of piling up.
securityAlertSchema.index(
  { type: 1, document_ref: 1 },
  { unique: true, partialFilterExpression: { status: 'open' }, name: 'one_open_alert' }
);

export default mongoose.model('SecurityAlert', securityAlertSchema);
