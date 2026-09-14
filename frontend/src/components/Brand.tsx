import { Link } from "react-router-dom";
import { ShieldCheck } from "lucide-react";
import { cn } from "@/lib/utils";

/**
 * SecureCertify brand lockup.
 *
 * The mark is a wax-seal inspired tile: an ink square with a paper shield-check,
 * and a tiny vermillion "registered" dot used as the seal's seal. The wordmark
 * sits in the editorial display serif with "Certify" in verification teal.
 */

export const BrandMark = ({ className }: { className?: string }) => (
  <span
    className={cn(
      "relative inline-flex h-9 w-9 items-center justify-center rounded-lg bg-primary text-primary-foreground shadow-soft",
      className,
    )}
  >
    <ShieldCheck className="h-5 w-5" strokeWidth={2.2} />
    {/* The seal's seal: an off-centre vermillion dot. */}
    <span className="absolute -right-0.5 -top-0.5 h-2 w-2 rounded-full bg-seal ring-2 ring-card" />
  </span>
);

export const Wordmark = ({
  inverse = false,
  className,
}: {
  inverse?: boolean;
  className?: string;
}) => (
  <span className={cn("font-display text-lg font-semibold tracking-tight", className)}>
    <span className={cn(!inverse ? "text-foreground" : "text-primary-foreground")}>Secure</span>
    <span className="text-secondary">Certify</span>
  </span>
);

export const Brand = ({
  inverse = false,
  link = true,
  className,
}: {
  inverse?: boolean;
  link?: boolean;
  className?: string;
}) => {
  const content = (
    <>
      <BrandMark />
      <Wordmark inverse={inverse} />
    </>
  );
  if (!link) {
    return (
      <span className={cn("inline-flex items-center gap-2.5", className)}>{content}</span>
    );
  }
  return (
    <Link
      to="/"
      className={cn(
        "inline-flex items-center gap-2.5 rounded-md focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring focus-visible:ring-offset-2",
        className,
      )}
      aria-label="SecureCertify home"
    >
      {content}
    </Link>
  );
};

export default Brand;