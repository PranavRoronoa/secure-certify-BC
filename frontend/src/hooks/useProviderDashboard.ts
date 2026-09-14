import { useQuery } from "@tanstack/react-query";
import { fetchDashboard } from "@/lib/providerApi";

export function useProviderDashboard() {
  return useQuery({
    queryKey: ["provider-dashboard"],
    queryFn: fetchDashboard,
    refetchInterval: 60_000,
  });
}