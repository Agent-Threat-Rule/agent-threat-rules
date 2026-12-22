/**
 * The ATR Lab mark: a frame holding an obelos (the site's sign for an attack)
 * and a stigme (its sign for "not settled yet"). Drawn by the same rules as
 * the other signs: one stroke weight, flat ends, a square dot.
 */
export function LabMark({ size = 44, className = "" }: { size?: number; className?: string }) {
  return (
    <svg viewBox="0 0 56 56" width={size} height={size} fill="none" stroke="currentColor" strokeWidth={3} strokeLinecap="butt" className={`shrink-0 ${className}`} aria-hidden="true">
      <rect x="5.5" y="5.5" width="45" height="45" />
      <line x1="14" y1="28" x2="34" y2="28" />
      <rect x="38" y="24.5" width="7" height="7" fill="currentColor" stroke="none" />
    </svg>
  );
}
