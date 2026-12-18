import { useEffect, useRef, useState } from "react";
import { useI18n } from "../i18n";

interface ClosePromptDialogProps {
  open: boolean;
  onCancel: () => void;
  onAction: (action: "tray" | "exit", remember: boolean) => void;
}

export function ClosePromptDialog({
  open,
  onCancel,
  onAction,
}: ClosePromptDialogProps) {
  const { t } = useI18n();
  const ref = useRef<HTMLDialogElement>(null);
  const [remember, setRemember] = useState(false);

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      setRemember(false);
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  return (
    <dialog
      ref={ref}
      className="ql-dialog"
      aria-labelledby="close-prompt-title"
      onClose={() => {
        if (ref.current) ref.current.returnValue = "";
        onCancel();
      }}
    >
      <div className="dialog-header">
        <h1 id="close-prompt-title" className="dialog-title">
          {t.closePromptTitle}
        </h1>
      </div>

      <div className="dialog-body" style={{ display: "flex", flexDirection: "column", gap: 14 }}>
        <p style={{ margin: 0, fontSize: 14, color: "var(--ink-secondary)" }}>
          {t.closePromptDesc}
        </p>
        <label style={{ display: "inline-flex", alignItems: "center", gap: 8, fontSize: 13, color: "var(--ink-secondary)", cursor: "pointer" }}>
          <input
            type="checkbox"
            checked={remember}
            onChange={(e) => setRemember(e.target.checked)}
          />
          {t.closePromptRemember}
        </label>
      </div>

      <div className="dialog-footer">
        <button type="button" className="tactile-btn" onClick={() => ref.current?.close()}>
          {t.cancel}
        </button>
        <button
          type="button"
          className="tactile-btn danger"
          onClick={() => onAction("exit", remember)}
        >
          {t.closePromptExit}
        </button>
        <button
          type="button"
          className="tactile-btn primary"
          autoFocus
          onClick={() => onAction("tray", remember)}
        >
          {t.closePromptTray}
        </button>
      </div>
    </dialog>
  );
}
