/**
 * Provider panel formatting helpers.
 *
 * Central spot for the small unit conversions the panel repeats (file size,
 * document age, expiry distance). All date handling stays on the ISO strings
 * the server returns; nothing recomputes an integrity verdict or lifecycle
 * state here — that stays with the server and is only ever rendered.
 */

export function formatFileSize(bytes: number | null | undefined): string {
  if (bytes === null || bytes === undefined || Number.isNaN(bytes)) return "—";
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(1)} MB`;
}

export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function formatDate(iso: string | null | undefined): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return "—";
  return d.toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric" });
}

/**
 * Humanised age of a document since it was issued, e.g. "3d ago", "2mo ago".
 * Pure presentation — computed from the date only, never from any verdict.
 */
export function formatAge(iso: string | null | undefined): string {
  if (!iso) return "—";
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return "—";
  const days = Math.floor((Date.now() - then) / 86_400_000);
  if (days < 0) return "today";
  if (days === 0) return "today";
  if (days === 1) return "1d ago";
  if (days < 30) return `${days}d ago`;
  if (days < 365) {
    const months = Math.floor(days / 30);
    return `${months}mo ago`;
  }
  return `${Math.floor(days / 365)}y ago`;
}

/**
 * Humanised remaining validity, e.g. "in 2 weeks". Never called for a
 * certificate the server already reports as EXPIRED/SUPERSEDED/REVOKED —
 * those verdicts are rendered, not re-derived here.
 */
export function formatUntil(validUntil: string | null | undefined): string {
  if (!validUntil) return "—";
  const then = new Date(validUntil).getTime();
  if (Number.isNaN(then)) return "—";
  const days = Math.ceil((then - Date.now()) / 86_400_000);
  if (days < 0) return "expired";
  if (days === 0) return "today";
  if (days === 1) return "tomorrow";
  if (days < 30) return `in ${days} days`;
  if (days < 365) return `in ${Math.floor(days / 30)} months`;
  return `in ${(days / 365).toFixed(1)} years`;
}

export function capitalize(text: string): string {
  return text.length > 0 ? text.charAt(0).toUpperCase() + text.slice(1) : text;
}

export function fileExtension(fileType: string): string {
  return (fileType || "pdf").toUpperCase();
}