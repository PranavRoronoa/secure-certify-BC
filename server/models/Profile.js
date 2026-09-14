import mongoose from 'mongoose';

const profileSchema = new mongoose.Schema(
  {
    id: {
      type: String,
      required: true,
      unique: true,
    },
    email: {
      type: String,
      required: true,
    },
    full_name: {
      type: String,
      default: '',
    },
    avatar_url: {
      type: String,
      default: '',
    },
    student_uid: {
      type: String,
      default: null,
    },
  },
  {
    timestamps: { createdAt: 'created_at', updatedAt: 'updated_at' },
    collection: 'profiles',
  }
);

const Profile = mongoose.model('Profile', profileSchema);

// Uniqueness is enforced only for real (non-null) Student UIDs. MongoDB unique
// indexes also index null values, which would forbid more than one profile
// without a UID — SQLite's UNIQUE treated NULLs as distinct, so we reproduce
// that with a partial index instead.
profileSchema.index(
  { student_uid: 1 },
  { unique: true, partialFilterExpression: { student_uid: { $type: 'string' } } }
);

export default Profile;