/**
 * Turns a thrown value into something safe and useful to show a user.
 *
 * Server-side errors in this app are already written as user-facing sentences
 * ("You do not have permission to..."), so those pass through unchanged. What
 * this catches are the ones that leak implementation detail: a failed fetch
 * surfaces as "Failed to fetch" / "NetworkError", which tells a user nothing
 * and is the single most common failure when the backend is not running.
 */
export function getErrorMessage(error: unknown, fallback: string): string {
  if (error instanceof Error && error.message) {
    if (/failed to fetch|networkerror|load failed|err_connection/i.test(error.message)) {
      return "Cannot reach the SecureCertify server. Check that it is running, then try again.";
    }
    return error.message;
  }
  if (typeof error === "string" && error.trim()) return error;
  return fallback;
}
