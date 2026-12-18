import { useEffect, useRef, useState } from "react";
import { formatCount } from "../lib/format";

/** Smooth tabular odometer number counter honoring prefers-reduced-motion. */
export function NumberTicker({ value }: { value: number }) {
  const [display, setDisplay] = useState(value);
  const prevRef = useRef(value);

  useEffect(() => {
    const start = prevRef.current;
    const end = value;
    prevRef.current = value;
    if (start === end) return;
    if (
      typeof window !== "undefined" &&
      window.matchMedia("(prefers-reduced-motion: reduce)").matches
    ) {
      setDisplay(end);
      return;
    }

    const duration = 320;
    const t0 = performance.now();
    let raf = 0;
    const tick = (now: number) => {
      const p = Math.min(1, (now - t0) / duration);
      const eased = 1 - Math.pow(1 - p, 3);
      setDisplay(Math.round(start + (end - start) * eased));
      if (p < 1) raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(raf);
  }, [value]);

  return <span className="tabular-nums">{formatCount(display)}</span>;
}

/** Accessible binary switch preserving native checkbox semantics + switch attr. */
interface SwitchControlProps {
  checked: boolean;
  onChange: (checked: boolean) => void;
  ariaLabel: string;
  dangerOn?: boolean;
  disabled?: boolean;
  label?: string;
}

export function SwitchControl({
  checked,
  onChange,
  ariaLabel,
  dangerOn = false,
  disabled = false,
  label,
}: SwitchControlProps) {
  const inputEl = (
    <button
      type="button"
      role="switch"
      disabled={disabled}
      aria-label={ariaLabel}
      aria-checked={checked}
      className={`ql-switch${dangerOn ? " danger-on" : ""}${checked ? " is-checked" : ""}`}
      onClick={() => onChange(!checked)}
    >
      <span className="ql-switch-thumb" aria-hidden="true" />
    </button>
  );

  if (!label) return inputEl;
  return (
    <label className={`switch-wrap${dangerOn && checked ? " blocked-on" : ""}`}>
      {inputEl}
      <span>{label}</span>
    </label>
  );
}

/**
 * Triggers a View Transition cleanly when supported, otherwise runs immediately.
 */
export function runViewTransition(fn: () => void) {
  const doc = document as Document & {
    startViewTransition?: (cb: () => void) => unknown;
  };
  if (
    typeof doc.startViewTransition === "function" &&
    !window.matchMedia("(prefers-reduced-motion: reduce)").matches
  ) {
    doc.startViewTransition(fn);
  } else {
    fn();
  }
}

/**
 * Pure TypeScript FLIP helper for smooth watchlist reorder/pinning.
 */
export function captureFlipPositions(container: HTMLElement | null): Map<string, DOMRect> {
  const map = new Map<string, DOMRect>();
  if (!container) return map;
  container.querySelectorAll<HTMLElement>("[data-flip-id]").forEach((el) => {
    const id = el.dataset.flipId;
    if (id) map.set(id, el.getBoundingClientRect());
  });
  return map;
}

export function playFlipAnimation(container: HTMLElement | null, prev: Map<string, DOMRect>) {
  if (!container || prev.size === 0) return;
  if (window.matchMedia("(prefers-reduced-motion: reduce)").matches) return;
  container.querySelectorAll<HTMLElement>("[data-flip-id]").forEach((el) => {
    const id = el.dataset.flipId;
    if (!id) return;
    const oldRect = prev.get(id);
    if (!oldRect) return;
    const nextRect = el.getBoundingClientRect();
    const dx = oldRect.left - nextRect.left;
    const dy = oldRect.top - nextRect.top;
    if (Math.abs(dx) < 1 && Math.abs(dy) < 1) return;
    el.animate(
      [
        { transform: `translate3d(${dx}px, ${dy}px, 0)` },
        { transform: "translate3d(0, 0, 0)" },
      ],
      { duration: 240, easing: "cubic-bezier(0.22, 1, 0.36, 1)" }
    );
  });
}
