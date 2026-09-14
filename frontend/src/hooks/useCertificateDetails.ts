import { useQuery } from "@tanstack/react-query";
import { fetchCertificateDetails } from "@/lib/providerApi";

export function useCertificateDetails(id: string | null | undefined) {
  return useQuery({
    queryKey: ["certificate-details", id ?? "none"],
    queryFn: () => fetchCertificateDetails(id as string),
    enabled: Boolean(id),
  });
}