import { Link } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import ProviderLayout from "@/components/shell/ProviderLayout";
import { KV, KVList, PageContainer, PageHeader, Panel, PanelHeader, TermHint } from "@/components/PageParts";
import { ROLE_NAMES } from "@/components/shell/navigation";
import { Button } from "@/components/ui/button";
import {
  Shield, FileText, Link2, QrCode, History,
} from "lucide-react";

const ProviderSettings = () => {
  const { user, userRole } = useAuth();

  return (
    <ProviderLayout>
      <PageContainer>
        <PageHeader
          title="Settings"
          description="Your account summary and how issuer-side policy is enforced on this platform."
        />

        <div className="grid items-start gap-5 lg:grid-cols-[1fr_1.5fr]">
          <Panel>
            <PanelHeader title={user?.user_metadata?.full_name || "Your account"} description={user?.email} />
            <div className="p-5">
              <KVList>
                <KV label="Role">{(userRole && ROLE_NAMES[userRole]) || "—"}</KV>
                <KV label="User code" mono>{user?.user_code || "—"}</KV>
              </KVList>
              <p className="mt-3 text-sm text-muted-foreground">
                Every action you take (issuing, protecting, verifying, superseding, revoking) is recorded against this account in the audit log.
              </p>
              <Button variant="outline" size="sm" className="mt-4" asChild>
                <Link to="/dashboard/profile">Edit profile</Link>
              </Button>
            </div>
          </Panel>

          <Panel>
            <PanelHeader title="How your certificates are protected" />
            <ul className="divide-y divide-border">
              {[
                {
                  icon: FileText,
                  title: "File rules",
                  body: "Only PDF, JPG, JPEG or PNG files up to 10 MB are accepted. The type is validated from the file bytes, not the extension, and the SHA-256 fingerprint is computed on issue.",
                },
                {
                  icon: QrCode,
                  title: "QR verification",
                  body: "Each certificate gets a unique QR reference shown only on its details page. Scanning it lets anyone verify — including the revocation and validity state — without exposing the file.",
                },
                {
                  icon: Link2,
                  title: "Ledger",
                  body: "Anchoring writes the fingerprint to this platform’s internal tamper-evident ledger. It is verifiable bookkeeping, not a public blockchain, and there is no wallet or gas involved.",
                },
                {
                  icon: History,
                  title: "Preserved history",
                  body: "Revoking or superseding a certificate keeps the original record and its audit trail. The lifecycle verdict changes; the history does not.",
                },
                {
                  icon: Shield,
                  title: "Provider boundaries",
                  body: "Your scope is limited to certificates you issued, as resolved server-side from your session. You cannot modify student-owned shares, and no endpoint exposes identity data beyond what the design needs.",
                },
              ].map((item) => (
                <li key={item.title} className="flex items-start gap-4 p-5">
                  <item.icon className="mt-0.5 h-5 w-5 shrink-0 text-primary" aria-hidden="true" />
                  <div>
                    <p className="font-bold">{item.title}</p>
                    <p className="mt-0.5 text-sm text-muted-foreground">{item.body}</p>
                  </div>
                </li>
              ))}
            </ul>
            <TermHint className="border-t border-border p-5">Policies are enforced by the server on every request. Anything shown here explains that enforcement; it is not a browser-side rule that could change it.</TermHint>
          </Panel>
        </div>
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderSettings;
