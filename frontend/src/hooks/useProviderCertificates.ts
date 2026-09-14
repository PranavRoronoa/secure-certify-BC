import { useQuery } from "@tanstack/react-query";
import { fetchCertificates, CertificateListParams } from "@/lib/providerApi";

export function useProviderCertificates(params: CertificateListParams = {}) {
  return useQuery({
    queryKey: ["provider-certificates", params],
    queryFn: () => fetchCertificates(params),
    placeholderData: (prev) => prev,
  });
}