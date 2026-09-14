import { Link } from "react-router-dom";
import { useAuth } from "@/contexts/AuthContext";
import ProviderLayout from "@/components/provider/ProviderLayout";
import { PageContainer, PageHeader, SoftSection, TermHint } from "@/components/PageParts";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import {
  User,
  Shield,
  FileText,
  Link2,
  QrCode,
  History,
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

        <div className="grid gap-6 lg:grid-cols-2">
          <SoftSection>
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
              <User className="h-4 w-4" /> Account
            </h3>
            <Card>
              <CardHeader>
                <CardTitle className="text-base">{user?.user_metadata?.full_name || "Your account"}</CardTitle>
                <CardDescription>{user?.email}</CardDescription>
              </CardHeader>
              <CardContent className="space-y-2 text-sm">
                <p className="text-muted-foreground">Role: <span className="font-medium text-foreground capitalize">{userRole?.replace(/_/g, " ") || "—"}</span></p>
                <p className="text-muted-foreground">User code: <span className="font-mono">{user?.user_code || "—"}</span></p>
                <p className="text-muted-foreground">
                  Every action you take — issuing, protecting, verifying, superseding, revoking — is
                  recorded against this account in the audit log.
                </p>
                <div className="pt-2">
                  <Button variant="outline" size="sm" asChild>
                    <Link to="/dashboard/profile">Edit profile</Link>
                  </Button>
                </div>
              </CardContent>
            </Card>
          </SoftSection>

          <SoftSection>
            <h3 className="mb-3 flex items-center gap-2 text-sm font-semibold text-muted-foreground">
              <FileText className="h-4 w-4" /> How your certificates are protected
            </h3>
            <ul className="space-y-3">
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
                  title: "Local Integrity Ledger",
                  body: "Anchoring writes the fingerprint to this platform's internal tamper-evident ledger. It is verifiable bookkeeping, not a public blockchain, and there is no wallet or gas involved.",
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
                <li key={item.title} className="flex items-start gap-3 rounded-lg border border-border/40 bg-background p-3">
                  <div className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-primary/10">
                    <item.icon className="h-4 w-4 text-primary" />
                  </div>
                  <div>
                    <p className="text-sm font-medium">{item.title}</p>
                    <p className="mt-0.5 text-xs text-muted-foreground leading-relaxed">{item.body}</p>
                  </div>
                </li>
              ))}
            </ul>
            <TermHint className="mt-3">
              Policies are enforced by the server on every request. Anything shown here is an
              explanation of that enforcement, not a client-side rule that could change it.
            </TermHint>
          </SoftSection>
        </div>
      </PageContainer>
    </ProviderLayout>
  );
};

export default ProviderSettings;