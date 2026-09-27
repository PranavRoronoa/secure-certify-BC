import { Button } from "@/components/ui/button";

interface QuickActionsProps {
  onPick: (question: string) => void;
  disabled?: boolean;
}

// Starter questions, offered only while the conversation is empty. Each one is
// just a normal message — there is no special-cased behaviour behind them, so
// adding or reworded a suggestion can never fork the logic.
const SUGGESTIONS = [
  "Show my certificates",
  "Check my certificate status",
  "How do I verify a certificate?",
  "How do I download my certificate?",
  "What does pending mean?",
];

const QuickActions = ({ onPick, disabled }: QuickActionsProps) => (
  <div className="flex flex-col gap-1.5 px-3 pb-1">
    <p className="text-[11px] text-muted-foreground">Try one of these:</p>
    <div className="flex flex-wrap gap-1.5">
      {SUGGESTIONS.map((question) => (
        <Button
          key={question}
          type="button"
          variant="outline"
          size="sm"
          disabled={disabled}
          onClick={() => onPick(question)}
          className="h-7 rounded-full px-2.5 text-xs font-normal"
        >
          {question}
        </Button>
      ))}
    </div>
  </div>
);

export default QuickActions;
