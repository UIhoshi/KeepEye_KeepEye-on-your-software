import { useRef } from "react";
import { useI18n } from "../i18n";
import { localizeIntegrityLevel } from "../lib/localizeBackend";
import type { AppDetail } from "../types";
import { SwitchControl } from "./Controls";

interface PermissionsPanelProps {
  detail: AppDetail;
  netBusy?: boolean;
  onToggleNetBlock: (blocked: boolean) => void;
  onToggleFirstStartup: (enable: boolean) => void;
  onOpenPermissionsTab: () => void;
  onRestoreAll: () => void;
  onConfirmTerminate: () => void;
}

export function PermissionsPanel({
  detail,
  netBusy = false,
  onToggleNetBlock,
  onToggleFirstStartup,
  onOpenPermissionsTab,
  onRestoreAll,
  onConfirmTerminate,
}: PermissionsPanelProps) {
  const { t } = useI18n();
  const { summary, permissions } = detail;
  const confirmRef = useRef<HTMLDialogElement>(null);

  const disabledStartupCount = permissions.startup_entries.filter((s) => !s.enabled).length;
  const firstStartup = permissions.startup_entries[0] ?? null;
  const privacyUsedCount = permissions.privacy_capabilities.filter((c) => c.last_used_start).length;

  const openTerminateModal = () => {
    confirmRef.current?.showModal();
  };

  const handleClose = () => {
    const dlg = confirmRef.current;
    if (!dlg) return;
    const val = dlg.returnValue;
    dlg.returnValue = "";
    if (val === "terminate") {
      onConfirmTerminate();
    }
  };

  return (
    <section className="panel" aria-label={t.permTitle}>
      <div className="panel-header">
        <h2 className="panel-title">{t.permTitle}</h2>
        <button
          type="button"
          className="panel-action-link danger"
          onClick={onRestoreAll}
        >
          {t.restoreAll}
        </button>
      </div>

      <div className="perm-list">
        <div className="perm-row">
          <div>
            <div className="perm-title">{t.permNetwork}</div>
            <div className="perm-sub">
              {permissions.net_blocked ? t.blocked : t.firewallReady}
            </div>
          </div>
          <SwitchControl
            checked={!permissions.net_blocked}
            disabled={permissions.is_protected || netBusy}
            ariaLabel={t.permNetwork}
            onChange={(allow) => onToggleNetBlock(!allow)}
          />
        </div>

        <div className="perm-row">
          <div>
            <div className="perm-title">{t.permStartup}</div>
            <div className="perm-sub tabular-nums">
              {permissions.startup_entries.length === 0
                ? "0"
                : disabledStartupCount > 0
                  ? t.disabledCount.replace("{n}", String(disabledStartupCount))
                  : `${permissions.startup_entries.length}`}
            </div>
          </div>
          {firstStartup ? (
            <SwitchControl
              checked={firstStartup.enabled}
              ariaLabel={firstStartup.name}
              onChange={onToggleFirstStartup}
            />
          ) : (
            <button type="button" className="panel-action-link" onClick={onOpenPermissionsTab}>
              {t.manage}
            </button>
          )}
        </div>

        <div className="perm-row">
          <div>
            <div className="perm-title">{t.permPrivacy}</div>
            <div className="perm-sub tabular-nums">
              {privacyUsedCount > 0 ? `${privacyUsedCount}` : "—"}
            </div>
          </div>
          <button type="button" className="tactile-btn" onClick={onOpenPermissionsTab}>
            {t.manage}
          </button>
        </div>

        <div className="perm-row">
          <div>
            <div className="perm-title">{t.permToken}</div>
            <div className="perm-sub">
              {localizeIntegrityLevel(permissions.integrity_level, t)}
              {permissions.privileges.length > 0
                ? ` · ${t.privsCount.replace("{n}", String(permissions.privileges.length))}`
                : ""}
            </div>
          </div>
          <button
            type="button"
            className="tactile-btn danger"
            disabled={!summary.is_running || permissions.is_protected}
            onClick={openTerminateModal}
          >
            {t.terminate}
          </button>
        </div>
      </div>

      <dialog
        ref={confirmRef}
        className="ql-dialog"
        aria-labelledby="terminate-dialog-title"
        onClose={handleClose}
      >
        <div className="dialog-header">
          <h1 id="terminate-dialog-title" className="dialog-title">
            {t.confirmTerminate}
          </h1>
        </div>
        <div className="dialog-body">
          <p style={{ margin: 0, fontSize: 14, color: "var(--ink-secondary)" }}>
            <strong>{summary.name}</strong>
            {summary.pids.length > 0 ? ` (${summary.pids.length} ${t.processesUnit})` : ""}
          </p>
        </div>
        <form method="dialog" className="dialog-footer">
          <button type="submit" value="cancel" className="tactile-btn" autoFocus>
            {t.cancel}
          </button>
          <button type="submit" value="terminate" className="tactile-btn danger">
            {t.confirmTerminate}
          </button>
        </form>
      </dialog>
    </section>
  );
}
