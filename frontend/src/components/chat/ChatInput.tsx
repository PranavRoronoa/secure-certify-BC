import { useRef, type KeyboardEvent } from "react";
import { SendHorizontal } from "lucide-react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

interface ChatInputProps {
  value: string;
  onChange: (value: string) => void;
  onSend: () => void;
  disabled?: boolean;
  maxLength: number;
}

const ChatInput = ({ value, onChange, onSend, disabled, maxLength }: ChatInputProps) => {
  const textareaRef = useRef<HTMLTextAreaElement | null>(null);

  // Enter sends, Shift+Enter inserts a newline — the convention every chat UI
  // uses, and the only keyboard handling this component needs.
  const handleKeyDown = (event: KeyboardEvent<HTMLTextAreaElement>) => {
    if (event.key === "Enter" && !event.shiftKey) {
      event.preventDefault();
      if (!disabled && value.trim()) onSend();
    }
  };

  // Grow with the content up to a cap, then scroll internally. Keeps the panel a
  // predictable height on a phone.
  const handleChange = (next: string) => {
    onChange(next);
    const el = textareaRef.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${Math.min(el.scrollHeight, 120)}px`;
  };

  return (
    <div className="flex items-end gap-2 border-t border-border/60 bg-card p-2.5">
      <textarea
        ref={textareaRef}
        value={value}
        onChange={(e) => handleChange(e.target.value)}
        onKeyDown={handleKeyDown}
        disabled={disabled}
        rows={1}
        maxLength={maxLength}
        placeholder="Ask about your certificates…"
        aria-label="Message the certificate assistant"
        className={cn(
          "max-h-[120px] min-h-[36px] flex-1 resize-none rounded-md border border-input bg-background px-2.5 py-2 text-sm",
          "placeholder:text-muted-foreground focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring",
          "disabled:cursor-not-allowed disabled:opacity-60",
        )}
      />
      {/* Disabled while a request is in flight as well as when there is nothing
          to send, so a double-tap cannot queue two identical turns. */}
      <Button
        type="button"
        size="icon"
        onClick={onSend}
        disabled={disabled || !value.trim()}
        aria-label="Send message"
      >
        <SendHorizontal className="h-4 w-4" />
      </Button>
    </div>
  );
};

export default ChatInput;
