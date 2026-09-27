import { Bot, User } from "lucide-react";
import { cn } from "@/lib/utils";
import type { ChatTurn } from "@/lib/chatApi";

interface ChatMessageProps {
  turn: ChatTurn;
  /** Assistant bubbles that were produced after a tool ran get a quiet footnote,
   *  so the user can see the answer came from their live records. */
  toolsUsed?: string[];
}

const TOOL_LABELS: Record<string, string> = {
  get_my_certificates: "your certificate list",
  get_certificate_status: "a certificate record",
  verify_certificate: "the verification check",
  get_application_status: "your access requests",
  get_certificate_download_information: "your download access",
};

function describeTools(tools: string[]): string | null {
  if (!tools.length) return null;
  const labels = tools
    .map((t) => TOOL_LABELS[t])
    .filter((l): l is string => Boolean(l));
  if (!labels.length) return null;
  return `Checked ${labels.join(", ")}.`;
}

const ChatMessage = ({ turn, toolsUsed = [] }: ChatMessageProps) => {
  const isUser = turn.role === "user";
  const footnote = isUser ? null : describeTools(toolsUsed);

  return (
    <div className={cn("flex gap-2.5", isUser ? "justify-end" : "justify-start")}>
      {!isUser && (
        <div
          aria-hidden="true"
          className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border/60 bg-muted/40"
        >
          <Bot className="h-3.5 w-3.5 text-secondary" />
        </div>
      )}

      <div className={cn("flex max-w-[85%] flex-col gap-1", isUser ? "items-end" : "items-start")}>
        <div
          className={cn(
            "whitespace-pre-wrap break-words rounded-lg px-3 py-2 text-sm leading-relaxed",
            isUser
              ? "bg-primary text-primary-foreground"
              : "border border-border/60 bg-muted/40 text-foreground",
          )}
        >
          {turn.content}
        </div>

        {footnote && (
          <p className="px-1 text-[11px] text-muted-foreground">{footnote}</p>
        )}
      </div>

      {isUser && (
        <div
          aria-hidden="true"
          className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border/60 bg-muted/40"
        >
          <User className="h-3.5 w-3.5 text-muted-foreground" />
        </div>
      )}
    </div>
  );
};

export default ChatMessage;
