import { useQuery } from "@tanstack/react-query";
import { lookupStudent } from "@/lib/providerApi";

/**
 * Resolves a Student UID to its owner, only while the UID is a non-empty
 * string. The result feeds the issue form's "preview student" step; the
 * server-side role check remains the authority — this is purely what to render.
 */
export function useStudentLookup(uid: string | null | undefined) {
  return useQuery({
    queryKey: ["provider-student-lookup", uid ?? "none"],
    queryFn: () => lookupStudent(uid as string),
    enabled: Boolean(uid && /[A-Za-z0-9-]/.test(uid)),
    retry: false,
  });
}