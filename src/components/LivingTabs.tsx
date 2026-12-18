import { useEffect, useLayoutEffect, useRef } from "react";

export interface TabOption<T extends string> {
  value: T;
  label: string;
}

interface LivingTabsProps<T extends string> {
  options: TabOption<T>[];
  value: T;
  onChange: (next: T) => void;
  ariaLabel: string;
  compact?: boolean;
}

export function LivingTabs<T extends string>({
  options,
  value,
  onChange,
  ariaLabel,
  compact = false,
}: LivingTabsProps<T>) {
  const containerRef = useRef<HTMLDivElement>(null);
  const indicatorRef = useRef<HTMLDivElement>(null);
  const btnRefs = useRef<Map<T, HTMLButtonElement>>(new Map());

  const updateIndicator = () => {
    const container = containerRef.current;
    const indicator = indicatorRef.current;
    const active = btnRefs.current.get(value);
    if (!container || !indicator || !active) return;
    const pad = compact ? 2 : 3;
    const x = active.offsetLeft - pad;
    indicator.style.width = `${active.offsetWidth}px`;
    indicator.style.transform = `translate3d(${x}px, 0, 0)`;
    if (active.offsetWidth > 0) {
      container.setAttribute("data-indicator-ready", "true");
    }
  };

  useLayoutEffect(() => {
    updateIndicator();
  });

  useEffect(() => {
    const raf = requestAnimationFrame(updateIndicator);
    const t = setTimeout(updateIndicator, 80);
    const container = containerRef.current;
    if (!container || typeof ResizeObserver === "undefined") {
      return () => {
        cancelAnimationFrame(raf);
        clearTimeout(t);
      };
    }
    const ro = new ResizeObserver(updateIndicator);
    ro.observe(container);
    return () => {
      cancelAnimationFrame(raf);
      clearTimeout(t);
      ro.disconnect();
    };
  });

  const handleKeyDown = (e: React.KeyboardEvent, idx: number) => {
    let nextIdx = -1;
    if (e.key === "ArrowRight") nextIdx = (idx + 1) % options.length;
    else if (e.key === "ArrowLeft") nextIdx = (idx - 1 + options.length) % options.length;
    else if (e.key === "Home") nextIdx = 0;
    else if (e.key === "End") nextIdx = options.length - 1;
    if (nextIdx >= 0) {
      e.preventDefault();
      const target = options[nextIdx].value;
      onChange(target);
      btnRefs.current.get(target)?.focus();
    }
  };

  return (
    <div
      ref={containerRef}
      role="tablist"
      aria-label={ariaLabel}
      className={`living-tabs${compact ? " compact" : ""}`}
    >
      <div ref={indicatorRef} className="living-tab-indicator" aria-hidden="true" />
      {options.map((opt, idx) => {
        const selected = opt.value === value;
        return (
          <button
            key={opt.value}
            ref={(el) => {
              if (el) btnRefs.current.set(opt.value, el);
              else btnRefs.current.delete(opt.value);
            }}
            type="button"
            role="tab"
            aria-selected={selected}
            tabIndex={selected ? 0 : -1}
            className="living-tab"
            onClick={() => onChange(opt.value)}
            onKeyDown={(e) => handleKeyDown(e, idx)}
          >
            {opt.label}
          </button>
        );
      })}
    </div>
  );
}
