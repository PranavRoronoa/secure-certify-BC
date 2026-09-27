import { useCallback, useEffect, useRef, useState } from "react";
import { Bot, MessageCircleOff, Sparkles, X } from "lucide-react";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
  SheetTrigger,
} from "@/components/ui/sheet";
import { Button } from "@/components/ui/button";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Skeleton } from "@/components/ui/skeleton";
import { useToast } from "@/hooks/use-toast";
import { getErrorMessage } from "@/lib/errors";
import { sendChatMessage, type ChatTurn } from "@/lib/chatApi";
import ChatMessage from "./ChatMessage";
import ChatInput from "./ChatInput";
import QuickActions from "./QuickActions";

const MAX_HISTORY = 20;

const GREETING: ChatTurn = {
  role: "assistant",
  content: "Hello! How can I help you with your certificates today?",
};

interface ChatWindowProps {
  /**
   * Changing this value wipes the local transcript. The parent passes the
   * signed-in user's id, so signing out (or switching accounts) clears a
   * conversation that belonged to the previous identity.
   */
  resetKey: string;
}

const ChatWindow = ({ resetKey }: ChatWindowProps) => {
  const [open, setOpen] = useState(false);
  const [input, setInput] = useState("");
  const [turns, setTurns] = useState<ChatTurn[]>([]);
  const [toolsByIndex, setToolsByIndex] = useState<Record<number, string[]>>({});
  const [sending, setSending] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const scrollRef = useRef<HTMLDivElement | null>(null);
  const { toast } = useToast();

  // Scroll to the latest message whenever the conversation grows or a send
  // settles. Wrapped in rAF so the new bubble has been laid out before we
  // measure scrollHeight.
  useEffect(() => {
    if (!open) return;
    const id = requestAnimationFrame(() => {
      if (scrollRef.current) {
        scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
      }
    });
    return () => cancelAnimationFrame(id);
  }, [open, turns.length, sending]);

  // Clear the error banner as soon as the user starts typing again.
  useEffect(() => {
    if (error && input) setError(null);
  }, [input, error]);

  const handleReset = useCallback(() => {
    setTurns([]);
    setToolsByIndex({});
    setError(null);
    setInput("");
  }, []);

  // Signing out must not leave one user's transcript in the DOM for the next.
  useEffect(() => {
    handleReset();
  }, [resetKey, handleReset]);

  const handleSend = async (override?: string) => {
    const text = (override ?? input).trim();
    if (!text || sending) return;

    const userTurn: ChatTurn = { role: "user", content: text };
    setTurns((prev) => [...prev, userTurn]);
    setInput("");
    setError(null);
    setSending(true);

    try {
      const reply = await sendChatMessage(
        text,
        turns.slice(-MAX_HISTORY).map((t) => ({ role: t.role, content: t.content })),
      );
      setTurns((prev) => [...prev, {
        role: "assistant",
        content: reply.message || "Sorry, I couldn't answer that right now.",
      }]);
      setToolsByIndex((prev) => {
        const next = { ...prev };
        // The assistant bubble lands at turns.length + 1 (turns.length user
        // bubbles exist, this one is the last).
        next[turns.length + 1] = reply.toolsUsed ?? [];
        return next;
      });
    } catch (err) {
      const message = getErrorMessage(err, "Could not reach the certificate assistant.");
      setError(message);
      toast({ variant: "destructive", title: "Assistant error", description: message });
      // Drop the user bubble we optimistically added, so retrying does not
      // duplicate the question in the transcript.
      setTurns((prev) =>
        prev.length > 0 && prev[prev.length - 1].role === "user" ? prev.slice(0, -1) : prev,
      );
    } finally {
      setSending(false);
    }
  };

  const handlePickSuggestion = (question: string) => {
    if (sending) return;
    // A quick action is just a normal message sent straight away — no
    // special-cased behaviour, and no duplicated business logic.
    void handleSend(question);
  };

  const handleOpenChange = (nextOpen: boolean) => {
    setOpen(nextOpen);
    if (nextOpen && turns.length === 0) setTurns([GREETING]);
    if (!nextOpen) setError(null);
  };

  const showSuggestions = turns.length === 1 && !sending && !error;

  return (
    <Sheet open={open} onOpenChange={handleOpenChange}>
      <SheetTrigger asChild>
        <Button
          aria-label="Open certificate assistant"
          className="fixed bottom-4 right-4 z-50 shadow-medium"
          size="icon"
        >
          <Sparkles className="h-5 w-5" />
        </Button>
      </SheetTrigger>

      {/* onOpenAutoFocus is cancelled so the caret stays in the textarea on
          mobile, rather than the sheet pulling focus to its close button. */}
      <SheetContent
        side="right"
        className="flex w-full flex-col gap-0 p-0 sm:max-w-md"
        onOpenAutoFocus={(e) => e.preventDefault()}
      >
        <SheetHeader className="space-y-1.5 border-b border-border/60 px-3 py-2.5">
          <SheetTitle className="flex items-center justify-between gap-2">
            <span className="flex items-center gap-2">
              <span
                aria-hidden="true"
                className="flex h-7 w-7 items-center justify-center rounded-md border border-border/60 bg-muted/40"
              >
                <Bot className="h-3.5 w-3.5 text-secondary" />
              </span>
              Certificate Assistant
            </span>
            <Button
              variant="ghost"
              size="icon"
              className="h-8 w-8"
              onClick={() => setOpen(false)}
              aria-label="Close chat"
            >
              <X className="h-4 w-4" />
            </Button>
          </SheetTitle>
          <SheetDescription className="text-left text-xs text-muted-foreground">
            Answers questions about your own certificates and access requests.
          </SheetDescription>
        </SheetHeader>

        <ScrollArea className="flex-1">
          <div ref={scrollRef} className="flex flex-col gap-3 p-3">
            {turns.map((turn, idx) => (
              <ChatMessage
                key={idx}
                turn={turn}
                toolsUsed={turn.role === "assistant" ? toolsByIndex[idx] : undefined}
              />
            ))}

            {sending && (
              <div className="flex items-start gap-2">
                <span
                  aria-hidden="true"
                  className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border/60 bg-muted/40"
                >
                  <Bot className="h-3.5 w-3.5 text-secondary" />
                </span>
                <div
                  className="max-w-[85%] space-y-1.5 rounded-lg border border-border/60 bg-muted/40 p-2.5"
                  role="status"
                  aria-label="The assistant is typing"
                >
                  <Skeleton className="h-2.5 w-3/4" />
                  <Skeleton className="h-2.5 w-2/3" />
                </div>
              </div>
            )}

            {error && (
              <div className="flex items-start gap-2">
                <span
                  aria-hidden="true"
                  className="mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-border/60 bg-muted/40"
                >
                  <MessageCircleOff className="h-3.5 w-3.5 text-destructive" />
                </span>
                <p className="max-w-[85%] rounded-lg border border-destructive/40 bg-destructive/5 p-2.5 text-xs text-destructive">
                  {error}
                </p>
              </div>
            )}

            {showSuggestions && <QuickActions onPick={handlePickSuggestion} disabled={sending} />}
          </div>
        </ScrollArea>

        <ChatInput
          value={input}
          onChange={setInput}
          onSend={() => void handleSend()}
          disabled={sending}
          maxLength={1000}
        />
      </SheetContent>
    </Sheet>
  );
};

export default ChatWindow;
