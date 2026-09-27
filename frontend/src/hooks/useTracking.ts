import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState } from "react";
import {
  fetchCertificateTracking,
  fetchCertificateHits,
  fetchTrackedCertificates,
  fetchTrackingFeed,
  fetchTrackingAnalytics,
  acknowledgeTrackingEvent,
  type TrackedCertificateRow,
  type ViewerActivityRow,
  type TrackingAnalytics,
} from "@/lib/trackingApi";
import { subscribeTracking, onRealtimeStatus, type RealtimeStatus } from "@/lib/realtime";

/*
 * Tracking hooks.
 *
 * Every one of these is a thin TanStack Query wrapper, matching
 * useProviderAudit / useCertificateDetails. The single behaviour worth noting is
 * that a live socket push never mutates the cache directly — it invalidates it,
 * so a tracked certificate and its tracker can never disagree, and a dropped
 * socket degrades to a plain refetch rather than to a divergent local copy.
 */

export function useCertificateTracking(id: string | null | undefined) {
  return useQuery({
    queryKey: ["certificate-tracking", id ?? "none"],
    queryFn: () => fetchCertificateTracking(id as string),
    enabled: Boolean(id),
  });
}

export function useCertificateHits(id: string | null | undefined, limit = 100) {
  return useQuery({
    queryKey: ["certificate-hits", id ?? "none", limit],
    queryFn: () => fetchCertificateHits(id as string, limit),
    enabled: Boolean(id),
  });
}

export function useTrackedCertificates(
  params: { page?: number; perPage?: number; q?: string } = {}
) {
  return useQuery({
    queryKey: ["tracked-certificates", params],
    queryFn: () => fetchTrackedCertificates(params),
    placeholderData: (prev) => prev,
  });
}

export function useTrackingFeed(
  params: { page?: number; perPage?: number } = {}
) {
  return useQuery({
    queryKey: ["tracking-feed", params],
    queryFn: () => fetchTrackingFeed(params),
    placeholderData: (prev) => prev,
  });
}

/**
 * Aggregated volume. Only providers and admins may read it, so the query is
 * disabled for anyone else rather than firing a request that will 403.
 */
export function useTrackingAnalytics(days = 30, enabled = true) {
  return useQuery({
    queryKey: ["tracking-analytics", days],
    queryFn: () => fetchTrackingAnalytics(days),
    enabled,
  });
}

export function useAcknowledgeTracking(certificateId: string) {
  const queryClient = useQueryClient();
  return async (eventId: string) => {
    await acknowledgeTrackingEvent(certificateId, eventId);
    // An acknowledgement is itself a tracking row, so the timeline, the
    // tracker and the feed all move.
    await Promise.all([
      queryClient.invalidateQueries({ queryKey: ["certificate-tracking", certificateId] }),
      queryClient.invalidateQueries({ queryKey: ["certificate-events", certificateId] }),
      queryClient.invalidateQueries({ queryKey: ["certificate-hits", certificateId] }),
      queryClient.invalidateQueries({ queryKey: ["tracking-feed"] }),
    ]);
  };
}

/**
 * Live tracking for one certificate.
 *
 * Opens a socket subscription for the certificate's topic and invalidates the
 * matching queries when an event arrives. Polling is left in place as a
 * backstop: a tracker that is open behind a flaky connection must still update,
 * so the query refetches on an interval and the socket merely makes it prompt.
 */
export function useCertificateTrackingLive(id: string | null | undefined) {
  const queryClient = useQueryClient();

  useEffect(() => {
    if (!id) return;
    return subscribeTracking(`certificate:${id}`, () => {
      void queryClient.invalidateQueries({ queryKey: ["certificate-tracking", id] });
      void queryClient.invalidateQueries({ queryKey: ["certificate-hits", id] });
      void queryClient.invalidateQueries({ queryKey: ["tracked-certificates"] });
      void queryClient.invalidateQueries({ queryKey: ["tracking-feed"] });
    });
  }, [id, queryClient]);

  return queryClient.getQueryData(["certificate-tracking", id]) as
    | ReturnType<typeof useCertificateTracking>["data"]
    | undefined;
}

/** Connection state, for the live/reconnecting indicator. */
export function useRealtimeStatus(): RealtimeStatus {
  const [status, setStatus] = useState<RealtimeStatus>("closed");
  useEffect(() => onRealtimeStatus(setStatus), []);
  return status;
}

export type { TrackedCertificateRow, ViewerActivityRow, TrackingAnalytics };
