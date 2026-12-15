import mongoose from 'mongoose';

const accessRequestSchema = new mongoose.Schema(
  {
    id: {
      type: String,
      required: true,
      unique: true,
    },
    interviewer_id: {
      type: String,
      required: true,
    },
    student_id: {
      type: String,
      required: true,
    },
    student_uid: {
      type: String,
      default: '',
    },
    status: {
      type: String,
      default: 'pending',
      enum: ['pending', 'approved', 'denied'],
    },
    requested_at: {
      type: Date,
      default: Date.now,
    },
    responded_at: {
      type: Date,
      default: null,
    },
    approved_certificate_ids: {
      type: mongoose.Schema.Types.Mixed,
      default: [],
    },
    // The student's choice at approval: may the interviewer save copies?
    allow_download: {
      type: Boolean,
      default: false,
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'access_requests',
  }
);

accessRequestSchema.index({ interviewer_id: 1 });
accessRequestSchema.index({ student_id: 1 });
accessRequestSchema.index({ status: 1 });
accessRequestSchema.index({ requested_at: 1 });
accessRequestSchema.index({ student_id: 1, requested_at: -1 });
accessRequestSchema.index({ interviewer_id: 1, requested_at: -1 });

const AccessRequest = mongoose.model('AccessRequest', accessRequestSchema);

export default AccessRequest;