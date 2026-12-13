import { useMemo } from "react";
import { cn } from "@/lib/utils";

/**
 * A guilloche-style rosette drawn from a record's identifier. The same record
 * always draws the same figure, so people can recognise it across screens. It
 * is an identity aid, not a security feature, and is hidden from assistive tech.
 */
const hash = (text: string) => {
  let h = 2166136261;
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
};

const rosettePaths = (seed: string) => {
  const h = hash(seed || "securecertify");
  const petals = 5 + (h % 9);
  const depth = 0.16 + ((h >>> 5) % 12) / 100;
  const ripple = 2 + ((h >>> 11) % 4);
  const layers = 5 + ((h >>> 17) % 3);
  return Array.from({ length: layers }, (_, layer) => {
    const phase = (layer / layers) * ((Math.PI * 2) / petals);
    let d = "";
    for (let step = 0; step <= 240; step++) {
      const t = (step / 240) * Math.PI * 2;
      const r = 36 * (1 + depth * Math.cos(petals * t + phase * petals) + 0.05 * Math.cos(petals * ripple * t - phase));
      d += `${step === 0 ? "M" : "L"}${(50 + r * Math.cos(t)).toFixed(2)} ${(50 + r * Math.sin(t)).toFixed(2)}`;
    }
    return d + "Z";
  });
};

export const Rosette = ({ seed, className, weight = 0.7, settle = false }: { seed: string; className?: string; weight?: number; settle?: boolean }) => {
  const paths = useMemo(() => rosettePaths(seed), [seed]);
  return (
    <svg
      viewBox="0 0 100 100"
      className={cn("shrink-0", settle && "animate-rosette-settle", className)}
      fill="none"
      stroke="currentColor"
      strokeWidth={weight}
      aria-hidden="true"
      focusable="false"
    >
      {paths.map((d, i) => (
        <path key={i} d={d} vectorEffect="non-scaling-stroke" />
      ))}
      <circle cx="50" cy="50" r="13" vectorEffect="non-scaling-stroke" />
      <circle cx="50" cy="50" r="47" vectorEffect="non-scaling-stroke" strokeDasharray="1 3" />
    </svg>
  );
};

export default Rosette;
