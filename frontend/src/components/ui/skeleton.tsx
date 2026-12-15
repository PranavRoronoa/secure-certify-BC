import * as React from "react";
import { cn } from "@/lib/utils";

export const Skeleton = React.forwardRef<HTMLDivElement, React.HTMLAttributes<HTMLDivElement>>(
  ({ className, ...props }, ref) => (
    <div
      ref={ref}
      className={cn(
        "animate-pulse rounded-sm border-none bg-muted flex h-full w-full",
        className,
      )}
      {...props}
    />
  ),
);
Skeleton.displayName = "Skeleton";
