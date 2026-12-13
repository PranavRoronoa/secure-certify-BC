import { Link } from "react-router-dom";
import { Rosette } from "@/components/record/Rosette";
import { cn } from "@/lib/utils";

/** SecureCertify lockup: the house rosette beside the name. Inherits text colour. */
export const Brand = ({ className, markOnlyOnSmall = false }: { className?: string; markOnlyOnSmall?: boolean }) => (
  <Link to="/" className={cn("inline-flex shrink-0 items-center gap-2.5 rounded-md", className)} aria-label="SecureCertify home">
    <Rosette seed="SecureCertify" className="h-8 w-8" weight={0.9} />
    <span className={cn("text-[1.0625rem] font-bold leading-none tracking-[-0.01em]", markOnlyOnSmall && "hidden sm:inline")}>SecureCertify</span>
  </Link>
);

export default Brand;
