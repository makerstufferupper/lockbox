import { RefreshCw } from "lucide-react";
import type { AuditRecord } from "../api";

interface AuditTabProps {
  entries: AuditRecord[];
  onRefresh: () => Promise<void>;
}

const badgeStyles: Record<string, string> = {
  allowed:
    "bg-green-50 text-green-700 border-green-200 dark:bg-green-300/15 dark:text-green-300 dark:border-green-300/30",
  denied:
    "bg-red-50 text-red-700 border-red-200 dark:bg-red-300/15 dark:text-red-300 dark:border-red-300/30",
  blocked_origin:
    "bg-red-50 text-red-700 border-red-200 dark:bg-red-300/15 dark:text-red-300 dark:border-red-300/30",
  blocked_policy:
    "bg-amber-50 text-amber-700 border-amber-200 dark:bg-amber-300/15 dark:text-amber-300 dark:border-amber-300/30",
  vault_locked:
    "bg-neutral-100 text-neutral-700 border-neutral-300 dark:bg-neutral-700/40 dark:text-neutral-300 dark:border-neutral-600/40",
  error:
    "bg-red-50 text-red-700 border-red-200 dark:bg-red-300/15 dark:text-red-300 dark:border-red-300/30",
};

export function AuditTab({ entries, onRefresh }: AuditTabProps) {
  return (
    <div className="space-y-4">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-lg font-semibold text-neutral-900 dark:text-neutral-100">Audit Log</h2>
          <p className="text-sm text-neutral-500 dark:text-neutral-400">
            Every secret injection, browser login fill, and policy block (secret values are never logged).
          </p>
        </div>
        <button
          onClick={() => void onRefresh()}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-full bg-white hover:bg-neutral-100 dark:bg-neutral-800 dark:hover:bg-neutral-700 border border-neutral-300 dark:border-neutral-700 text-xs font-medium text-neutral-700 dark:text-neutral-200 cursor-pointer"
        >
          <RefreshCw className="w-3.5 h-3.5" />
          Refresh
        </button>
      </div>

      {entries.length === 0 ? (
        <div className="bg-white dark:bg-neutral-900 border border-neutral-300 dark:border-neutral-800 border-dashed rounded-2xl p-12 text-center text-neutral-500 dark:text-neutral-400">
          No agent activity recorded yet.
        </div>
      ) : (
        <div className="bg-white dark:bg-neutral-900 border border-neutral-200 dark:border-neutral-800 rounded-2xl overflow-hidden shadow-xs dark:shadow-none">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-neutral-50 dark:bg-neutral-950/60 border-b border-neutral-200 dark:border-neutral-800 text-neutral-500 dark:text-neutral-400">
                <tr>
                  <th className="py-2.5 px-3 font-medium">Time</th>
                  <th className="py-2.5 px-3 font-medium">Agent</th>
                  <th className="py-2.5 px-3 font-medium">Action</th>
                  <th className="py-2.5 px-3 font-medium">Secret</th>
                  <th className="py-2.5 px-3 font-medium">Target</th>
                  <th className="py-2.5 px-3 font-medium">Decision</th>
                  <th className="py-2.5 px-3 font-medium">Detail</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-neutral-200/80 dark:divide-neutral-800/70">
                {entries.map((entry) => (
                  <tr key={entry.id} className="hover:bg-neutral-50 dark:hover:bg-neutral-800/40">
                    <td className="py-2.5 px-3 text-neutral-500 dark:text-neutral-400 whitespace-nowrap font-mono">
                      {new Date(entry.timestamp).toLocaleTimeString()}
                    </td>
                    <td className="py-2.5 px-3 text-neutral-900 dark:text-neutral-100 font-medium">
                      {entry.agentName || "-"}
                    </td>
                    <td className="py-2.5 px-3 text-neutral-700 dark:text-neutral-300 font-mono">
                      {entry.action}
                    </td>
                    <td className="py-2.5 px-3 text-neutral-700 dark:text-neutral-300 font-mono">
                      {entry.secretSlug || "-"}
                    </td>
                    <td
                      className="py-2.5 px-3 text-neutral-700 dark:text-neutral-300 font-mono max-w-[240px] truncate"
                      title={entry.target}
                    >
                      {entry.target}
                    </td>
                    <td className="py-2.5 px-3">
                      <span
                        className={`inline-block px-2 py-0.5 rounded-full border font-medium ${
                          badgeStyles[entry.decision] ||
                          "bg-neutral-100 text-neutral-700 border-neutral-300 dark:bg-neutral-800 dark:text-neutral-300 dark:border-neutral-700"
                        }`}
                      >
                        {entry.decision}
                        {entry.statusCode ? ` (${entry.statusCode})` : ""}
                      </span>
                    </td>
                    <td
                      className="py-2.5 px-3 text-neutral-500 dark:text-neutral-400 max-w-[260px] truncate"
                      title={entry.detail ?? ""}
                    >
                      {entry.detail || ""}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
