import { X } from "lucide-react";
import { useEffect, useRef } from "react";
import { LANGUAGE_OPTIONS, useI18n, type LangPref } from "../i18n";
import type { CloseBehavior } from "../types";
import { LivingTabs } from "./LivingTabs";

interface SettingsDialogProps {
  open: boolean;
  closeBehavior: CloseBehavior;
  themePref: "system" | "light" | "dark";
  onClose: () => void;
  onChangeCloseBehavior: (next: CloseBehavior) => void;
  onChangeThemePref: (next: "system" | "light" | "dark") => void;
}

export function SettingsDialog({
  open,
  closeBehavior,
  themePref,
  onClose,
  onChangeCloseBehavior,
  onChangeThemePref,
}: SettingsDialogProps) {
  const { lang, langPref, setLangPref, t } = useI18n();
  const activeLangLabel = LANGUAGE_OPTIONS.find((opt) => opt.code === lang)?.label ?? "English";
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open && !dlg.open) dlg.showModal();
    else if (!open && dlg.open) dlg.close();
  }, [open]);

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg || "closedBy" in HTMLDialogElement.prototype) return;
    const outside = (e: PointerEvent) => {
      const r = dlg.getBoundingClientRect();
      return e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom;
    };
    let pressedOutside = false;
    const onDown = (e: PointerEvent) => {
      pressedOutside = outside(e);
    };
    const onUp = (e: PointerEvent) => {
      if (pressedOutside && outside(e)) dlg.close();
    };
    dlg.addEventListener("pointerdown", onDown);
    dlg.addEventListener("pointerup", onUp);
    return () => {
      dlg.removeEventListener("pointerdown", onDown);
      dlg.removeEventListener("pointerup", onUp);
    };
  }, []);

  return (
    <dialog
      ref={ref}
      className="ql-dialog"
      aria-labelledby="settings-dialog-title"
      onClose={() => {
        if (ref.current) ref.current.returnValue = "";
        onClose();
      }}
      {...({ closedby: "any" } as Record<string, string>)}
    >
      <div className="dialog-header">
        <h1 id="settings-dialog-title" className="dialog-title">
          {t.settingsTitle}
        </h1>
        <button
          type="button"
          className="icon-btn"
          aria-label={t.close}
          onClick={() => ref.current?.close()}
          autoFocus
        >
          <X size={16} />
        </button>
      </div>

      <div className="dialog-body" style={{ display: "flex", flexDirection: "column", gap: 18 }}>
        <div className="perm-row" style={{ borderBottom: "1px solid var(--hairline)", paddingBottom: 14 }}>
          <label htmlFor="ql-lang-select" className="perm-title">
            {t.settingsLang}
          </label>
          <select
            id="ql-lang-select"
            className="time-select"
            style={{ minWidth: 190 }}
            value={langPref}
            onChange={(e) => setLangPref(e.target.value as LangPref)}
          >
            <option value="auto">
              {t.langAuto} · {activeLangLabel}
            </option>
            {LANGUAGE_OPTIONS.map((opt) => (
              <option key={opt.code} value={opt.code}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 8, paddingBottom: 14, borderBottom: "1px solid var(--hairline)" }}>
          <div className="perm-title">{t.settingsClose}</div>
          <div style={{ alignSelf: "flex-start" }}>
            <LivingTabs<CloseBehavior>
              ariaLabel={t.settingsClose}
              value={closeBehavior}
              onChange={onChangeCloseBehavior}
              options={[
                { value: "ask", label: t.closeAsk },
                { value: "tray", label: t.closeTray },
                { value: "exit", label: t.closeExit },
              ]}
            />
          </div>
        </div>

        <div style={{ display: "flex", flexDirection: "column", gap: 8 }}>
          <div className="perm-title">{t.settingsTheme}</div>
          <div style={{ alignSelf: "flex-start" }}>
            <LivingTabs<"system" | "light" | "dark">
              ariaLabel={t.settingsTheme}
              value={themePref}
              onChange={onChangeThemePref}
              options={[
                { value: "system", label: t.themeSystem },
                { value: "light", label: t.themeLight },
                { value: "dark", label: t.themeDark },
              ]}
            />
          </div>
        </div>
      </div>

      <div className="dialog-footer">
        <button type="button" className="tactile-btn" onClick={() => ref.current?.close()}>
          {t.close}
        </button>
      </div>
    </dialog>
  );
}
