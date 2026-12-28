"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { useReducedMotion } from "@/lib/use-reduced-motion";

/**
 * A figure that draws itself the first time it scrolls into view. Children
 * mark their parts with data-d ("line", "fade", "pop", "grow") and an order
 * (style --i); the keyframes are in globals.css under "Figures that draw
 * themselves". Without script, or with reduced motion, the figure is simply
 * there: parts are hidden only once this component has armed it. A figure
 * already on screen when the page loads is left alone, so nothing the reader
 * can see is taken away and drawn again.
 */
export function Draw({ children, className = "" }: { children: ReactNode; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  const reduced = useReducedMotion();
  const [state, setState] = useState<"still" | "armed" | "play">("still");

  useEffect(() => {
    const el = ref.current;
    if (!el || reduced) return;
    let first = true;
    const io = new IntersectionObserver(
      ([entry]) => {
        const onScreenAtLoad = first && entry.isIntersecting;
        first = false;
        if (onScreenAtLoad) {
          io.disconnect();
        } else if (entry.isIntersecting) {
          setState("play");
          io.disconnect();
        } else {
          setState((s) => (s === "still" ? "armed" : s));
        }
      },
      { threshold: 0.18 },
    );
    io.observe(el);
    return () => io.disconnect();
  }, [reduced]);

  const cls = reduced || state === "still" ? "" : state === "armed" ? "fig-armed" : "fig-armed fig-play";
  return <div ref={ref} className={`${cls} ${className}`}>{children}</div>;
}
