import { useState } from "react";
import { useSearchParams } from "react-router-dom";
import DashboardLayout from "@/components/shell/DashboardLayout";
import { PageContainer, PageHeader } from "@/components/PageParts";
import { Switch } from "@/components/ui/switch";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import OverviewTab from "./OverviewTab";
import PqcTab from "./PqcTab";
import BlockchainTab from "./BlockchainTab";
import VerifyTab from "./VerifyTab";
import DemoTab from "./DemoTab";
import AuditTab from "./AuditTab";

const TABS = [
  ["overview", "Overview"],
  ["pqc", "Post-quantum"],
  ["blockchain", "Blockchain"],
  ["verify", "Verify documents"],
  ["demo", "Live demonstration"],
  ["audit", "Audit trail"],
] as const;

const SecurityCenter = () => {
  const [params, setParams] = useSearchParams();
  const requested = params.get("tab");
  const tab = TABS.some(([value]) => value === requested) ? requested! : "overview";
  const [includeDemo, setIncludeDemo] = useState(false);
  const open = (value: string) => setParams({ tab: value }, { replace: true });

  return (
    <DashboardLayout>
      <PageContainer>
        <PageHeader
          title="Security center"
          description="How documents are fingerprinted, signed with quantum-resistant keys and recorded on a blockchain. Check any of them here."
          actions={
            !["verify", "demo"].includes(tab) && (
              <label className="flex items-center gap-2 text-sm">
                <Switch checked={includeDemo} onCheckedChange={setIncludeDemo} />
                Include demonstration data
              </label>
            )
          }
        />
        <Tabs value={tab} onValueChange={open} orientation="vertical" className="grid items-start gap-5 lg:grid-cols-[13rem_minmax(0,1fr)]">
          <TabsList className="no-scrollbar flex h-auto w-full justify-start overflow-x-auto lg:sticky lg:top-4 lg:flex-col lg:items-stretch lg:overflow-visible lg:rounded-2xl lg:p-2">
            {TABS.map(([value, label]) => (
              <TabsTrigger key={value} value={value} className="shrink-0 lg:justify-start lg:rounded-xl lg:py-2.5">
                {label}
              </TabsTrigger>
            ))}
          </TabsList>
          <div className="min-w-0">
            <TabsContent value="overview" className="mt-0"><OverviewTab includeDemo={includeDemo} onOpen={open} /></TabsContent>
            <TabsContent value="pqc" className="mt-0"><PqcTab includeDemo={includeDemo} /></TabsContent>
            <TabsContent value="blockchain" className="mt-0"><BlockchainTab includeDemo={includeDemo} /></TabsContent>
            <TabsContent value="verify" className="mt-0"><VerifyTab /></TabsContent>
            <TabsContent value="demo" className="mt-0"><DemoTab /></TabsContent>
            <TabsContent value="audit" className="mt-0"><AuditTab includeDemo={includeDemo} /></TabsContent>
          </div>
        </Tabs>
      </PageContainer>
    </DashboardLayout>
  );
};

export default SecurityCenter;
