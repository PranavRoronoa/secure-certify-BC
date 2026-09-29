import mongoose from 'mongoose';

// Must match STUDENT_UID_PATTERN in routes/auth.js. Plain ASCII, 3-32 chars,
// starting with a letter or number.
const STUDENT_UID_PATTERN = /^[A-Z0-9][A-Z0-9-]{2,31}$/;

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
    // Minted once by the server at registration and immutable afterwards: the
    // write path in middleware/authorize.js rejects any update that names this
    // field, and the backfill in services/studentUids.js only ever fills a
    // gap. This validator is defence in depth — it makes an out-of-shape UID
    // unpersistable even from code that bypasses the request layer, so the
    // exact-match UID lookups on the public verify and provider routes can
    // never be defeated by a value they would not recognise.
    student_uid: {
      type: String,
      default: null,
      validate: {
        validator(value) {
          // null means "not a student account yet", which is a legitimate
          // state for every non-student role.
          return value == null || STUDENT_UID_PATTERN.test(value);
        },
        message:
          'Student UID must be 3-32 characters using letters, numbers and dashes, starting with a letter or number',
      },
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