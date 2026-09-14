import { useQuery } from "@tanstack/react-query";
import { fetchAudit, AuditParams } from "@/lib/providerApi";

export function useProviderAudit(params: AuditParams = {}) {
  return useQuery({
    queryKey: ["provider-audit", params],
    queryFn: () => fetchAudit(params),
    placeholderData: (prev) => prev,
  });
}