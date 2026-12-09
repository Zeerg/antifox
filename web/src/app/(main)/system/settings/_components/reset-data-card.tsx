"use client";

import * as React from "react";

import { AlertTriangleIcon, Trash2Icon } from "lucide-react";
import { useTranslation } from "react-i18next";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { api } from "@/lib/api";
import { type ResetDataStatus, requestResetData, resetDataStatus } from "@/lib/reset-data";

import { CONFIRM_WORD, ResetDataDialog } from "./reset-data-dialog";

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

export function ResetDataCard() {
  const { t } = useTranslation();
  const [isAdmin, setIsAdmin] = React.useState(false);
  const [status, setStatus] = React.useState<ResetDataStatus | null>(null);
  const [open, setOpen] = React.useState(false);
  const [busy, setBusy] = React.useState(false);

  React.useEffect(() => {
    let alive = true;
    void api
      .rbacMe()
      // Go serializes an empty role list as null.
      .then((me) => (me.roles ?? []).some((r) => r.id === "admin"))
      .catch(() => false)
      .then((admin) => {
        if (alive) setIsAdmin(admin);
      });
    return () => {
      alive = false;
    };
  }, []);

  const load = React.useCallback(async () => {
    try {
      setStatus(await resetDataStatus());
    } catch (e) {
      toast.error(t("settings.resetData.loadFailed", { msg: (e as Error).message }));
    }
  }, [t]);

  React.useEffect(() => {
    if (isAdmin) void load();
  }, [isAdmin, load]);

  function openDialog() {
    setOpen(true);
    void load();
  }

  // The wipe runs at the next boot, so completion shows up as a last_result stamped at or after our request.
  async function waitForReset(requestedAt: string) {
    const deadline = Date.now() + 120000;
    while (Date.now() < deadline) {
      await sleep(2000);
      let s: ResetDataStatus;
      try {
        s = await resetDataStatus();
      } catch {
        continue; // server is down while it restarts
      }
      const r = s.last_result;
      if (!r || new Date(r.at) < new Date(requestedAt)) continue;
      if (r.ok) {
        toast.success(t("settings.resetData.done"));
        await sleep(1200);
        window.location.reload();
        return;
      }
      setStatus(s);
      setBusy(false);
      setOpen(false);
      toast.error(t("settings.resetData.failed", { msg: r.error }));
      return;
    }
    // Without a supervisor the server stays down with the reset still flagged; the pending notice tells the user to start it.
    setStatus((prev) => prev && { ...prev, pending: true });
    setBusy(false);
    setOpen(false);
    toast.error(t("settings.resetData.timeout"));
  }

  async function confirmReset() {
    setBusy(true);
    let requestedAt: string;
    try {
      requestedAt = (await requestResetData(CONFIRM_WORD)).requested_at;
    } catch (e) {
      setBusy(false);
      toast.error(t("settings.resetData.requestFailed", { msg: (e as Error).message }));
      void load();
      return;
    }
    await waitForReset(requestedAt);
  }

  if (!isAdmin) return null;

  const lastFailed = status?.last_result && !status.last_result.ok ? status.last_result : null;

  return (
    <Card className="max-w-2xl lg:max-w-none">
      <CardHeader>
        <CardTitle className="flex items-center gap-2 text-base text-destructive">
          <Trash2Icon className="size-4" />
          {t("settings.resetData.title")}
        </CardTitle>
        <CardDescription>{t("settings.resetData.desc")}</CardDescription>
      </CardHeader>
      <CardContent className="flex flex-col gap-3">
        {status?.pending && (
          <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-amber-700 text-xs dark:text-amber-400">
            <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
            <span>{t("settings.resetData.pending")}</span>
          </div>
        )}
        {lastFailed && (
          <p className="text-destructive text-xs">
            {t("settings.resetData.lastFailed", {
              at: new Date(lastFailed.at).toLocaleString(),
              msg: lastFailed.error,
            })}
          </p>
        )}
        <div>
          <Button variant="destructive" size="sm" onClick={openDialog} disabled={!!status?.pending}>
            <Trash2Icon />
            {t("settings.resetData.open")}
          </Button>
        </div>
      </CardContent>
      <ResetDataDialog
        open={open}
        onOpenChange={(o) => {
          if (!busy) setOpen(o);
        }}
        status={status}
        busy={busy}
        onConfirm={confirmReset}
      />
    </Card>
  );
}
