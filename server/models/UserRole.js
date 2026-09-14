import mongoose from 'mongoose';

const userRoleSchema = new mongoose.Schema(
  {
    id: {
      type: String,
      required: true,
      unique: true,
    },
    user_id: {
      type: String,
      required: true,
      ref: 'User',
    },
    role: {
      type: String,
      required: true,
      enum: ['student', 'student_admin', 'certificate_provider', 'interviewer'],
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'user_roles',
  }
);

userRoleSchema.index({ user_id: 1, role: 1 }, { unique: true });
userRoleSchema.index({ role: 1 });

const UserRole = mongoose.model('UserRole', userRoleSchema);

export default UserRole;