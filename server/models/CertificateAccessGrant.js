import mongoose from 'mongoose';

const certificateAccessGrantSchema = new mongoose.Schema(
  {
    id: {
      type: String,
      required: true,
      unique: true,
    },
    certificate_id: {
      type: String,
      required: true,
    },
    owner_user_id: {
      type: String,
      required: true,
    },
    interviewer_user_id: {
      type: String,
      required: true,
    },
    permissions: {
      type: [String],
      default: ['view', 'verify', 'download'],
      enum: ['view', 'verify', 'download'],
    },
    access_request_id: {
      type: String,
      default: null,
    },
    granted_at: {
      type: Date,
      default: Date.now,
    },
    expires_at: {
      type: Date,
      default: null,
    },
    revoked_at: {
      type: Date,
      default: null,
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'certificate_access_grants',
  }
);

certificateAccessGrantSchema.index({ interviewer_user_id: 1 });
certificateAccessGrantSchema.index({ certificate_id: 1 });
certificateAccessGrantSchema.index({ access_request_id: 1 });
certificateAccessGrantSchema.index({ certificate_id: 1, interviewer_user_id: 1 });
certificateAccessGrantSchema.index({ owner_user_id: 1, created_at: -1 });
certificateAccessGrantSchema.index({ expires_at: 1 });
certificateAccessGrantSchema.index({ revoked_at: 1 });

const CertificateAccessGrant = mongoose.model('CertificateAccessGrant', certificateAccessGrantSchema);

export default CertificateAccessGrant;