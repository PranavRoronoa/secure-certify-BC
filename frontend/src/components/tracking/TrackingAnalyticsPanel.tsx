import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts";
import {
  ChartContainer,
  ChartTooltip,
  ChartTooltipContent,
} from "@/components/ui/chart";
import type { ChartConfig } from "@/components/ui/chart";
import { formatDate } from "@/utils/certificateFormatters";
import { formatEventAction } from "@/components/provider/ActivityRow";
import { Progress } from "@/components/ui/progress";
import type { TrackingAnalytics } from "@/lib/trackingApi";

/*
 * Tracking analytics.
 *
 * A volume-over-time bar chart plus per-action and per-actor-role breakdowns.
 * The chart's x-axis is a list of dates, so the labels are formatted with
 * formatDate rather than left as raw ISO strings.
 *
 * Scope is decided by the server and echoed back as `analytics.scope`: a
 * provider sees only their own certificates, an admin sees the whole system.
 * An interviewer or student gets a 403 and the panel is never rendered for them.
 */

const chartConfig: ChartConfig = {
  events: { label: "Tracking events", color: "hsl(var(--secondary))" },
};

function Stat({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border border-border/60 bg-background px-3 py-2">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="mt-0.5 font-mono text-lg font-semibold tabular-nums">{value}</p>
    </div>
  );
}

function Breakdown({
  title,
  counts,
  total,
  emptyLabel,
}: {
  title: string;
  counts: Record<string, number>;
  total: number;
  emptyLabel: string;
}) {
  const entries = Object.entries(counts).sort((a, b) => b[1] - a[1]);
  return (
    <div>
      <h4 className="text-sm font-medium">{title}</h4>
      {entries.length === 0 ? (
        <p className="mt-2 text-xs text-muted-foreground">{emptyLabel}</p>
      ) : (
        <ul className="mt-2 space-y-2">
          {entries.map(([key, count]) => (
            <li key={key}>
              <div className="flex items-baseline justify-between gap-3 text-xs">
                <span className="capitalize">
                  {key === "public" || key.includes("_")
                    ? formatEventAction(key)
                    : key.charAt(0).toUpperCase() + key.slice(1)}
                </span>
                <span className="font-mono tabular-nums text-muted-foreground">{count}</span>
              </div>
              <Progress
                value={total > 0 ? Math.round((count / total) * 100) : 0}
                className="mt-1 h-1.5"
              />
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function TrackingAnalyticsPanel({
  analytics,
  isLoading,
}: {
  analytics?: TrackingAnalytics;
  isLoading?: boolean;
}) {
  if (isLoading) {
    return <p className="text-sm text-muted-foreground">Loading tracking analytics…</p>;
  }
  if (!analytics) return null;

  const chartData = analytics.series.map((point) => ({
    ...point,
    label: formatDate(point.day),
  }));

  return (
    <div className="space-y-5">
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <Stat label="Events (window)" value={analytics.totalEvents} />
        <Stat label="Views" value={analytics.byAction.viewed || 0} />
        <Stat
          label="Public verifications"
          value={(analytics.byAction.public_verified || 0) + (analytics.byAction.tracking_viewed || 0)}
        />
        <Stat label="Days covered" value={analytics.windowDays} />
      </div>

      <div>
        <h4 className="mb-2 text-sm font-medium">Activity over the last {analytics.windowDays} days</h4>
        <ChartContainer config={chartConfig} className="h-48 w-full">
          <BarChart data={chartData} margin={{ left: 4, right: 8, top: 4 }}>
            <CartesianGrid vertical={false} strokeDasharray="3 3" stroke="hsl(var(--border))" />
            <XAxis
              dataKey="label"
              tickLine={false}
              axisLine={false}
              tickMargin={8}
              minTickGap={24}
              stroke="hsl(var(--muted-foreground))"
              fontSize={11}
            />
            <YAxis
              tickLine={false}
              axisLine={false}
              width={28}
              allowDecimals={false}
              stroke="hsl(var(--muted-foreground))"
              fontSize={11}
            />
            <ChartTooltip content={<ChartTooltipContent />} />
            <Bar dataKey="events" fill="hsl(var(--secondary))" radius={[3, 3, 0, 0]} />
          </BarChart>
        </ChartContainer>
      </div>

      <div className="grid gap-5 sm:grid-cols-2">
        <Breakdown
          title="By action"
          counts={analytics.byAction}
          total={analytics.totalEvents}
          emptyLabel="No tracking events in this window."
        />
        <Breakdown
          title="By viewer role"
          counts={analytics.byActorRole}
          total={analytics.totalEvents}
          emptyLabel="No tracking events in this window."
        />
      </div>

      {analytics.topCertificates.length > 0 && (
        <div>
          <h4 className="mb-2 text-sm font-medium">Most tracked certificates</h4>
          <ul className="divide-y divide-border/40">
            {analytics.topCertificates.map((cert) => (
              <li key={cert.certificateId} className="flex items-center justify-between gap-3 py-2">
                <div className="min-w-0">
                  <p className="truncate text-sm">{cert.certificateName || cert.certificateId}</p>
                  <p className="text-xs text-muted-foreground">
                    Student {cert.studentUid || "—"} · {cert.views} views ·{" "}
                    {cert.verifications} verifications · {cert.downloads} downloads
                  </p>
                </div>
                <span className="shrink-0 font-mono text-xs tabular-nums text-muted-foreground">
                  {cert.events}
                </span>
              </li>
            ))}
          </ul>
        </div>
      )}

      <p className="text-xs text-muted-foreground">
        {analytics.scope === "provider"
          ? "Counted across the certificates you issued."
          : "Counted across every certificate in the registry."}
      </p>
    </div>
  );
}
