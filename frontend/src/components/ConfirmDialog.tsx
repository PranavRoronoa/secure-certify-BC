import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { Label } from "@/components/ui/label";
import { Textarea } from "@/components/ui/textarea";

export interface Confirmation {
  title: string;
  description: string;
  confirmLabel: string;
  destructive?: boolean;
  /** When set, a written reason is required and passed to onConfirm. */
  reasonLabel?: string;
  onConfirm: (reason: string) => void;
}

/** Ask before an action that cannot be quietly undone. Replaces window.confirm and window.prompt. */
export function ConfirmDialog({ request, onClose }: { request: Confirmation | null; onClose: () => void }) {
  const [reason, setReason] = useState("");
  useEffect(() => setReason(""), [request]);

  return (
    <Dialog open={!!request} onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader>
          <DialogTitle>{request?.title}</DialogTitle>
          <DialogDescription>{request?.description}</DialogDescription>
        </DialogHeader>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            request?.onConfirm(reason.trim());
            onClose();
          }}
        >
          {request?.reasonLabel && (
            <div className="mb-4 space-y-2">
              <Label htmlFor="confirm-reason">{request.reasonLabel}</Label>
              <Textarea id="confirm-reason" required value={reason} onChange={(event) => setReason(event.target.value)} />
            </div>
          )}
          <div className="flex flex-col-reverse gap-2 sm:flex-row sm:justify-end">
            <Button type="button" variant="outline" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant={request?.destructive ? "destructive" : "default"} disabled={!!request?.reasonLabel && !reason.trim()}>
              {request?.confirmLabel}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
