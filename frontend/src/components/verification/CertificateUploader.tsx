import { useCallback, useRef, useState } from "react";
import { UploadCloud, FileText, X } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Progress } from "@/components/ui/progress";
import { cn } from "@/lib/utils";

const ACCEPTED_EXT = ["pdf", "jpg", "jpeg", "png"];
const ACCEPT_ATTR = ".pdf,.jpg,.jpeg,.png,application/pdf,image/jpeg,image/png";
const MAX_BYTES = 10 * 1024 * 1024;

function extOf(name: string): string {
  const parts = name.split(".");
  return parts.length > 1 ? parts[parts.length - 1].toLowerCase() : "";
}

function humanSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(0)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

interface CertificateUploaderProps {
  onVerify: (file: File) => void;
  busy: boolean;
  progress: number;
}

export function CertificateUploader({ onVerify, busy, progress }: CertificateUploaderProps) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [dragOver, setDragOver] = useState(false);

  const validateAndSet = useCallback((f: File | undefined | null) => {
    setError(null);
    if (!f) return;
    if (!ACCEPTED_EXT.includes(extOf(f.name))) {
      setError(`Unsupported file type. Allowed: ${ACCEPTED_EXT.join(", ").toUpperCase()}.`);
      return;
    }
    if (f.size > MAX_BYTES) {
      setError("That file is larger than the 10 MB limit.");
      return;
    }
    if (f.size === 0) {
      setError("That file appears to be empty.");
      return;
    }
    setFile(f);
  }, []);

  const onDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault();
      setDragOver(false);
      if (busy) return;
      validateAndSet(e.dataTransfer.files?.[0]);
    },
    [busy, validateAndSet],
  );

  const clear = () => {
    setFile(null);
    setError(null);
    if (inputRef.current) inputRef.current.value = "";
  };

  return (
    <div>
      <div
        role="button"
        tabIndex={0}
        aria-label="Upload a certificate file"
        onClick={() => !busy && inputRef.current?.click()}
        onKeyDown={(e) => {
          if ((e.key === "Enter" || e.key === " ") && !busy) inputRef.current?.click();
        }}
        onDragOver={(e) => {
          e.preventDefault();
          if (!busy) setDragOver(true);
        }}
        onDragLeave={() => setDragOver(false)}
        onDrop={onDrop}
        className={cn(
          "flex flex-col items-center justify-center gap-2 rounded-2xl border-2 border-dashed px-5 py-12 text-center transition-colors",
          dragOver ? "border-primary bg-accent" : "border-input bg-muted/50",
          busy ? "cursor-not-allowed opacity-70" : "cursor-pointer hover:border-primary/60",
        )}
      >
        <UploadCloud className="h-12 w-12 text-primary" aria-hidden="true" />
        <p className="text-lg font-bold">Drop a certificate here, or choose a file</p>
        <p className="text-xs text-muted-foreground">
          PDF, JPG, JPEG or PNG, up to 10 MB, one file at a time
        </p>
        <input
          ref={inputRef}
          type="file"
          accept={ACCEPT_ATTR}
          className="hidden"
          onChange={(e) => validateAndSet(e.target.files?.[0])}
        />
      </div>

      {error && (
        <p role="alert" className="mt-3 rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-sm text-destructive">
          {error}
        </p>
      )}

      {file && (
        <div className="mt-4 flex items-center justify-between rounded-lg border border-border/60 bg-card px-3 py-2">
          <div className="flex min-w-0 items-center gap-3">
            <FileText className="h-5 w-5 shrink-0 text-primary" />
            <div className="min-w-0">
              <p className="truncate text-sm font-medium">{file.name}</p>
              <p className="text-xs text-muted-foreground">
                {humanSize(file.size)}, {extOf(file.name).toUpperCase()}
              </p>
            </div>
          </div>
          {!busy && (
            <Button variant="ghost" size="icon" onClick={clear} aria-label="Remove file">
              <X className="h-4 w-4" />
            </Button>
          )}
        </div>
      )}

      {busy && (
        <div className="mt-4 space-y-2">
          <Progress value={progress} />
          <p className="text-xs text-muted-foreground">
            {progress < 100 ? `Uploading… ${progress}%` : "Analysing the document (OCR, extraction, matching, integrity, ledger, lifecycle)…"}
          </p>
        </div>
      )}

      <div className="mt-4 flex gap-2">
        <Button size="lg" onClick={() => file && onVerify(file)} disabled={!file || busy}>
          {busy ? "Verifying…" : "Verify certificate"}
        </Button>
        {file && !busy && (
          <Button variant="outline" size="lg" onClick={clear}>
            Clear
          </Button>
        )}
      </div>
    </div>
  );
}
