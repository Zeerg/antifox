"use client";

import * as React from "react";

import { Loader2Icon } from "lucide-react";
import { useTranslation } from "react-i18next";

import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import type { ResetDataStatus } from "@/lib/reset-data";

// The server only accepts this exact word, so it stays untranslated in every locale.
export const CONFIRM_WORD = "RESET";

interface Props {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  status: ResetDataStatus | null;
  busy: boolean;
  onConfirm: () => void;
}

export function ResetDataDialog({ open, onOpenChange, status, busy, onConfirm }: Props) {
  const { t } = useTranslation();
  const [confirmText, setConfirmText] = React.useState("");

  React.useEffect(() => {
    if (!open) setConfirmText("");
  }, [open]);

  const counts = status?.counts;
  const deleted: { label: string; count?: number }[] = [
    { label: t("settings.resetData.deleted.tasks"), count: counts?.tasks },
    { label: t("settings.resetData.deleted.findings"), count: counts?.findings },
    { label: t("settings.resetData.deleted.assets"), count: counts?.assets },
    { label: t("settings.resetData.deleted.companies"), count: counts?.companies },
    { label: t("settings.resetData.deleted.conversations"), count: counts?.conversations },
    { label: t("settings.resetData.deleted.reports"), count: counts?.reports },
    { label: t("settings.resetData.deleted.llmUsage"), count: (counts?.llm_usage ?? 0) + (counts?.llm_records ?? 0) },
    { label: t("settings.resetData.deleted.securityEvents"), count: counts?.security_events },
    { label: t("settings.resetData.deleted.policyDecisions"), count: counts?.sec_policy_decisions },
    {
      label: t("settings.resetData.deleted.notificationEvents"),
      count: (counts?.notification_events ?? 0) + (counts?.notification_deliveries ?? 0),
    },
    { label: t("settings.resetData.deleted.mcpStats"), count: (counts?.mcp_stats ?? 0) + (counts?.skill_stats ?? 0) },
    { label: t("settings.resetData.deleted.labRuns"), count: counts?.sec_lab_runs },
    { label: t("settings.resetData.deleted.knowledge") },
    { label: t("settings.resetData.deleted.traffic") },
    { label: t("settings.resetData.deleted.agentFiles") },
  ];

  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent className="max-h-[85vh] overflow-y-auto data-[size=default]:sm:max-w-lg">
        <AlertDialogHeader>
          <AlertDialogTitle>{t("settings.resetData.dialogTitle")}</AlertDialogTitle>
          <AlertDialogDescription asChild>
            <div className="space-y-3 text-left">
              <p className="font-medium text-destructive">{t("settings.resetData.warning")}</p>
              <div>
                <p className="font-medium text-foreground">{t("settings.resetData.deletedHeading")}</p>
                <ul className="mt-1 space-y-0.5">
                  {deleted.map((d) => (
                    <li key={d.label} className="flex justify-between gap-3">
                      <span>{d.label}</span>
                      {d.count !== undefined && (
                        <span className="font-mono text-foreground tabular-nums">{d.count}</span>
                      )}
                    </li>
                  ))}
                </ul>
              </div>
              <div>
                <p className="font-medium text-foreground">{t("settings.resetData.keptHeading")}</p>
                <p>{t("settings.resetData.kept")}</p>
              </div>
              <div>
                <p className="font-medium text-foreground">{t("settings.resetData.notClearedHeading")}</p>
                <p>{t("settings.resetData.notCleared")}</p>
              </div>
            </div>
          </AlertDialogDescription>
        </AlertDialogHeader>
        <div className="space-y-1.5">
          <Label htmlFor="reset-data-confirm">{t("settings.resetData.typeToConfirm", { word: CONFIRM_WORD })}</Label>
          <Input
            id="reset-data-confirm"
            autoComplete="off"
            className="font-mono"
            placeholder={CONFIRM_WORD}
            value={confirmText}
            disabled={busy}
            onChange={(e) => setConfirmText(e.target.value)}
          />
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel disabled={busy}>{t("common.cancel")}</AlertDialogCancel>
          <AlertDialogAction
            onClick={(e) => {
              e.preventDefault();
              onConfirm();
            }}
            disabled={busy || confirmText !== CONFIRM_WORD || !!status?.pending}
            className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
          >
            {busy && <Loader2Icon className="animate-spin" />}
            {busy ? t("settings.resetData.restarting") : t("settings.resetData.confirm")}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}
