import { get, post } from "@/lib/api";

// Engagement-data reset. The POST only flags the reset: the server restarts and
// wipes at its next boot, so completion is read back from last_result.
export interface ResetDataStatus {
  counts: {
    tasks: number;
    findings: number;
    assets: number;
    companies: number;
    conversations: number;
    reports: number;
    llm_usage?: number;
    llm_records?: number;
    security_events?: number;
    sec_policy_decisions?: number;
    notification_events?: number;
    notification_deliveries?: number;
    mcp_stats?: number;
    skill_stats?: number;
    sec_lab_runs?: number;
  };
  pending: boolean;
  last_result: { at: string; ok: boolean; error: string } | null; // null if a reset never ran
}

export const resetDataStatus = () => get<ResetDataStatus>("/settings/reset-data");

export const requestResetData = (confirm: string) =>
  post<{ ok: boolean; requested_at: string }>("/settings/reset-data", { confirm });
