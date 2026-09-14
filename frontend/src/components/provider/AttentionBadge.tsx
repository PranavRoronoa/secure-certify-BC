import { Badge } from "@/components/ui/badge";
import { attentionLabel } from "@/utils/certificateStatus";

/**
 * Renders a certificate's "needs attention" reason. Amber always means
 * "needs attention", mirrored here: recoverable/business state (expired,
 * pending sync) is warning, hard problems (tampered, file gone) are
 * destructive, and "not protected" is a neutral invitation to anchor.
 */
export const AttentionBadge = ({ reason }: { reason: string }) => {
  switch (reason) {
    case "integrity_mismatch":
    case "file_missing":
      return <Badge variant="destructive">{attentionLabel(reason)}</Badge>;
    case "expired":
    case "revoke_pending":
      return <Badge variant="warning">{attentionLabel(reason)}</Badge>;
    case "not_protected":
      return <Badge variant="secondary">{attentionLabel(reason)}</Badge>;
    default:
      return <Badge variant="outline">{attentionLabel(reason)}</Badge>;
  }
};