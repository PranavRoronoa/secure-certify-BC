import { ReactNode } from "react";
import AppShell from "@/components/shell/AppShell";

const ProviderLayout = ({ children }: { children: ReactNode }) => (
  <AppShell
    note={
      <>
        Actions are written to the audit log. Anchors are held on this platform&apos;s{" "}
        <span className="font-semibold text-foreground">Local Integrity Ledger</span>, tamper-evident bookkeeping internal to SecureCertify and
        not a public blockchain.
      </>
    }
  >
    {children}
  </AppShell>
);

export default ProviderLayout;
