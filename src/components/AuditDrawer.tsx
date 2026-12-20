import { RotateCcw, Trash2, X } from "lucide-react";
import { useEffect, useRef } from "react";
import { useI18n } from "../i18n";
import { formatTimeShort, ruleTypeLabel } from "../lib/format";
import { localizeAppName } from "../lib/localizeBackend";
import type { AuditRule } from "../types";

interface AuditDrawerProps {
  open: boolean;
  rules: AuditRule[];
  dbSizeBytes: number;
  onClose: () => void;
  onRestoreRule: (ruleId: string) => void;
  onRestoreAll: () => void;
  onClearHistory: () => void;
}

export function AuditDrawer({
  open,
  rules,
  dbSizeBytes,
  onClose,
  onRestoreRule,
  onRestoreAll,
  onClearHistory,
}: AuditDrawerProps) {
  const { t } = useI18n();
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if (open && !dlg.open) {
      dlg.showModal();
    } else if (!open && dlg.open) {
      dlg.close();
    }
  }, [open]);

  // Fallback light-dismiss when closedby="any" is unsupported
  useEffect(() => {
    const dlg = ref.current;
    if (!dlg) return;
    if ("closedBy" in HTMLDialogElement.prototype) return;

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

  const handleClose = () => {
    if (ref.current) ref.current.returnValue = "";
    onClose();
  };

  const activeRules = rules.filter((r) => r.active);
  const dbMb = (dbSizeBytes / (1024 * 1024)).toFixed(2);

  return (
    <dialog
      ref={ref}
      className="ql-dialog drawer"
      aria-labelledby="audit-drawer-title"
      onClose={handleClose}
      {...({ closedby: "any" } as Record<string, string>)}
    >
      <div className="dialog-header">
        <h1 id="audit-drawer-title" className="dialog-title">
          {t.auditTitle}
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

      <div className="dialog-body">
        <div
          style={{
            display: "flex",
            alignItems: "center",
            justifyContent: "space-between",
            paddingBottom: 12,
            marginBottom: 12,
            borderBottom: "1px solid var(--hairline)",
            fontSize: 13,
            color: "var(--ink-secondary)",
          }}
        >
          <span className="tabular-nums">
            {t.rulesActive}: {activeRules.length} · DB {dbMb} MB
          </span>
          {activeRules.length > 0 && (
            <button type="button" className="panel-action-link danger" onClick={onRestoreAll}>
              {t.restoreAll}
            </button>
          )}
        </div>

        {activeRules.length === 0 ? (
          <div className="empty-state" style={{ minHeight: 160 }}>
            <span>{t.auditEmptyTitle}</span>
            <span>{t.auditEmptySub}</span>
          </div>
        ) : (
          <div className="perm-list">
            {activeRules.map((rule) => (
              <div key={rule.id} className="perm-row" style={{ alignItems: "flex-start" }}>
                <div style={{ minWidth: 0, flex: 1 }}>
                  <div className="perm-title">
                    {localizeAppName(rule.app_name, t)} · {ruleTypeLabel(rule.rule_type, t)}
                  </div>
                  <div
                    className="perm-sub mono"
                    style={{ overflow: "hidden", textOverflow: "ellipsis" }}
                    title={rule.target}
                  >
                    {rule.target}
                  </div>
                  <div className="perm-sub tabular-nums">
                    {t.createdAt.replace("{time}", formatTimeShort(rule.created_at))}
                  </div>
                </div>
                <button
                  type="button"
                  className="tactile-btn"
                  onClick={() => onRestoreRule(rule.id)}
                >
                  <RotateCcw size={13} aria-hidden="true" />
                  {t.restore}
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="dialog-footer" style={{ justifyContent: "space-between" }}>
        <button type="button" className="tactile-btn danger" onClick={onClearHistory}>
          <Trash2 size={14} aria-hidden="true" />
          {t.clearHistory}
        </button>
        <button type="button" className="tactile-btn" onClick={() => ref.current?.close()}>
          {t.close}
        </button>
      </div>
    </dialog>
  );
}
